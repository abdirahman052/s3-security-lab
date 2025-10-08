# save as s3_upload_presign.py
import boto3, datetime 
s3 = boto3.client ('s3', region_name= 'us-east-2')
bucket = "abdirahman-cyber-lab"
key="hello.txt"
# upload
s3.upload_file("hello.txt", bucket, key)
#presigned URL (expires in 300s)
url = s3.generate_presigned_url(
"get_object",
Params={"Bucket": bucket, "Key": key},
ExpiresIn=300,
)
print("Uploaded:", key)
print("Presigned URL (5 min):", url)
