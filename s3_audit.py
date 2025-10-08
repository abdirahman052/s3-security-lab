# s3_audit.py
import boto3, botocore

REGION  = "us-east-2"
BUCKET  = "abdirahman-cyber-lab"

s3 = boto3.client("s3", region_name=REGION)

def check_block_public_access(bucket):
    try:
        resp = s3.get_public_access_block(Bucket=bucket)
        cfg  = resp["PublicAccessBlockConfiguration"]
        ok = all([
            cfg.get("BlockPublicAcls", False),
            cfg.get("IgnorePublicAcls", False),
            cfg.get("BlockPublicPolicy", False),
            cfg.get("RestrictPublicBuckets", False),
        ])
        return ok, cfg
    except botocore.exceptions.ClientError as e:
        if e.response["Error"]["Code"] == "NoSuchPublicAccessBlockConfiguration":
            return False, {}
        raise

def check_policy_public(bucket):
    try:
        status = s3.get_bucket_policy_status(Bucket=bucket)["PolicyStatus"]
        # IsPublic == True means ANYONE on the internet could be allowed by policy
        return not status.get("IsPublic", False), status
    except botocore.exceptions.ClientError as e:
        # No policy at all is OK (not public)
        if e.response["Error"]["Code"] in ("NoSuchBucketPolicy","NoSuchPolicy"):
            return True, {"IsPublic": False}
        raise

def check_default_encryption(bucket):
    try:
        enc = s3.get_bucket_encryption(Bucket=bucket)
        rules = enc["ServerSideEncryptionConfiguration"]["Rules"]
        # If we have any rule, we’re good enough for this lab
        return True, rules
    except botocore.exceptions.ClientError as e:
        if e.response["Error"]["Code"] in ("ServerSideEncryptionConfigurationNotFoundError","NoSuchBucket"):
            return False, []
        raise

def check_versioning(bucket):
    try:
        v = s3.get_bucket_versioning(Bucket=bucket)
        return v.get("Status") == "Enabled", v
    except botocore.exceptions.ClientError:
        return False, {}

def check_bucket_acl_public(bucket):
    # Simple ACL test: look for AllUsers/AuthenticatedUsers grants on the BUCKET
    acl = s3.get_bucket_acl(Bucket=bucket)
    public = []
    for g in acl.get("Grants", []):
        gr = g.get("Grantee", {})
        uri = gr.get("URI", "")
        if "AllUsers" in uri or "AuthenticatedUsers" in uri:
            public.append({"Permission": g.get("Permission"), "GranteeURI": uri})
    return (len(public) == 0), public

def main():
    print(f"=== S3 Security Audit: {BUCKET} ({REGION}) ===")

    ok_bpa, bpa_cfg   = check_block_public_access(BUCKET)
    ok_pol, pol_stat  = check_policy_public(BUCKET)
    ok_enc, enc_rules = check_default_encryption(BUCKET)
    ok_ver, ver_stat  = check_versioning(BUCKET)
    ok_acl, acl_info  = check_bucket_acl_public(BUCKET)

    findings = []

    findings.append(("Block Public Access", ok_bpa, bpa_cfg))
    findings.append(("Bucket Policy not public", ok_pol, pol_stat))
    findings.append(("Default encryption enabled", ok_enc, enc_rules))
    findings.append(("Versioning enabled", ok_ver, ver_stat))
    findings.append(("No public ACLs on bucket", ok_acl, acl_info))

    failures = [name for (name, ok, _) in findings if not ok]

    print("\nResults:")
    for name, ok, detail in findings:
        status = "PASS " if ok else "FAIL "
        print(f" - {name}: {status}")
        if not ok and detail:
            print(f"   details: {detail}")

    if failures:
        print("\n️  Risky settings found:")
        for f in failures:
            print(f" - {f}")
    else:
        print("\n No risky settings found. Nice hardening!")

if __name__ == "__main__":
    main()

