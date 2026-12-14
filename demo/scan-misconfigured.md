# IaC Scan report

**Files scanned:** 2  
**Resources scanned:** 10  
**Findings:** 15 — overall risk: **Critical** (2 Critical, 8 High, 4 Medium, 1 Low)

| # | Severity | Check | Resource | Location | CIS |
|---|----------|-------|----------|----------|-----|
| 1 | Critical | IAM_WILDCARD_ADMIN | `aws_iam_policy.admin_everything` | main.tf.json:21 | CIS 1.22 |
| 2 | Critical | SG_WORLD_ALL_PORTS | `aws_security_group.wide_open` | main.tf.json:103 | CIS 5.2 / 5.3 |
| 3 | High | SNAPSHOT_PUBLIC | `snapshot.nightly_backup_public` | extra.json:5 | CIS 2.3.3 |
| 4 | High | SG_WORLD_ADMIN_PORT | `security_group_rule.rdp_from_anywhere` | extra.json:13 | CIS 5.2 / 5.3 |
| 5 | High | RDS_PUBLIC | `aws_db_instance.orders` | main.tf.json:5 | CIS 2.3.3 |
| 6 | High | IAM_WILDCARD_SERVICE | `aws_iam_policy.s3_full_access` | main.tf.json:25 | CIS 1.22 |
| 7 | High | S3_PUBLIC_ACCESS | `aws_s3_bucket.customer_uploads` | main.tf.json:56 | CIS 2.1.5 |
| 8 | High | S3_PUBLIC_POLICY | `aws_s3_bucket.customer_uploads` | main.tf.json:56 | CIS 2.1.5 |
| 9 | High | SG_WORLD_ADMIN_PORT | `aws_security_group.web_and_admin` | main.tf.json:80 | CIS 5.2 / 5.3 |
| 10 | High | SG_WORLD_SENSITIVE_PORT | `aws_security_group.web_and_admin` | main.tf.json:80 | CIS 5.2 |
| 11 | Medium | RDS_UNENCRYPTED | `aws_db_instance.orders` | main.tf.json:5 | CIS 2.3.1 |
| 12 | Medium | EBS_UNENCRYPTED | `aws_ebs_volume.scratch` | main.tf.json:14 | CIS 2.2.1 |
| 13 | Medium | IAM_WILDCARD_RESOURCE | `aws_iam_policy.unscoped_read` | main.tf.json:38 | CIS 1.22 |
| 14 | Medium | S3_ENCRYPTION_DISABLED | `aws_s3_bucket.customer_uploads` | main.tf.json:56 | CIS 2.1.1 |
| 15 | Low | S3_LOGGING_DISABLED | `aws_s3_bucket.customer_uploads` | main.tf.json:56 | CIS 3.6 |

## Details

### 1. [Critical] IAM policy grants full administrative access (* on *)

- **Check:** IAM_WILDCARD_ADMIN (CIS 1.22)
- **Resource:** `aws_iam_policy.admin_everything`
- **Location:** samples/misconfigured/main.tf.json:21
- **Evidence:** Policy statement allows Action "*" on Resource "*" -- unrestricted access to the whole account.
- **Remediation:** Replace the wildcard with the specific actions and resource ARNs the workload actually needs (least privilege).

### 2. [Critical] Security group allows ingress from 0.0.0.0/0 on ALL ports

- **Check:** SG_WORLD_ALL_PORTS (CIS 5.2 / 5.3)
- **Resource:** `aws_security_group.wide_open`
- **Location:** samples/misconfigured/main.tf.json:103
- **Evidence:** Ingress rule exposes every port (protocol "-1" or range 0-65535) to the entire internet.
- **Remediation:** Restrict ingress to the specific ports the service needs and to known source CIDR ranges or security groups. Never expose all ports to 0.0.0.0/0.

### 3. [High] Snapshot is shared publicly

- **Check:** SNAPSHOT_PUBLIC (CIS 2.3.3)
- **Resource:** `snapshot.nightly_backup_public`
- **Location:** samples/misconfigured/extra.json:5
- **Evidence:** The snapshot is shared with "all", so anyone with an AWS account can copy it and read the data on it.
- **Remediation:** Remove the public share. Share snapshots only with specific account IDs, and audit existing shares.

### 4. [High] Security group exposes an admin port to 0.0.0.0/0

- **Check:** SG_WORLD_ADMIN_PORT (CIS 5.2 / 5.3)
- **Resource:** `security_group_rule.rdp_from_anywhere`
- **Location:** samples/misconfigured/extra.json:13
- **Evidence:** Ingress rule exposes RDP (3389) to the entire internet.
- **Remediation:** Remove the public rule. Reach admin ports through a bastion host, VPN, or SSM Session Manager, and scope any direct rule to your own IP range.

### 5. [High] RDS database instance is publicly accessible

- **Check:** RDS_PUBLIC (CIS 2.3.3)
- **Resource:** `aws_db_instance.orders`
- **Location:** samples/misconfigured/main.tf.json:5
- **Evidence:** The instance sets publicly_accessible = true, giving it a public IP address reachable from the internet.
- **Remediation:** Set publicly_accessible = false, place the instance in private subnets, and reach it through the application tier or a bastion/VPN.

### 6. [High] IAM policy grants a whole service wildcard on all resources

- **Check:** IAM_WILDCARD_SERVICE (CIS 1.22)
- **Resource:** `aws_iam_policy.s3_full_access`
- **Location:** samples/misconfigured/main.tf.json:25
- **Evidence:** Policy allows s3:* on Resource "*".
- **Remediation:** Scope the policy to the individual actions required and to specific resource ARNs.

### 7. [High] S3 bucket is publicly accessible via ACL

- **Check:** S3_PUBLIC_ACCESS (CIS 2.1.5)
- **Resource:** `aws_s3_bucket.customer_uploads`
- **Location:** samples/misconfigured/main.tf.json:56
- **Evidence:** Bucket ACL is "public-read-write", which grants access to everyone on the internet.
- **Remediation:** Set the bucket ACL to "private", enable S3 Block Public Access at the account and bucket level, and audit bucket policies for public grants.

### 8. [High] S3 bucket policy grants public access (Principal "*")

- **Check:** S3_PUBLIC_POLICY (CIS 2.1.5)
- **Resource:** `aws_s3_bucket.customer_uploads`
- **Location:** samples/misconfigured/main.tf.json:56
- **Evidence:** Bucket policy allows principal * to perform: s3:GetObject, s3:PutObject.
- **Remediation:** Restrict the bucket policy Principal to specific AWS accounts or IAM principals, and enable S3 Block Public Access as a guardrail.

### 9. [High] Security group exposes an admin port to 0.0.0.0/0

- **Check:** SG_WORLD_ADMIN_PORT (CIS 5.2 / 5.3)
- **Resource:** `aws_security_group.web_and_admin`
- **Location:** samples/misconfigured/main.tf.json:80
- **Evidence:** Ingress rule exposes SSH (22) to the entire internet.
- **Remediation:** Remove the public rule. Reach admin ports through a bastion host, VPN, or SSM Session Manager, and scope any direct rule to your own IP range.

### 10. [High] Security group exposes a database/service port to 0.0.0.0/0

- **Check:** SG_WORLD_SENSITIVE_PORT (CIS 5.2)
- **Resource:** `aws_security_group.web_and_admin`
- **Location:** samples/misconfigured/main.tf.json:80
- **Evidence:** Ingress rule exposes MySQL (3306) to the entire internet.
- **Remediation:** Databases and internal services must never be internet-facing. Restrict the rule to the application tier's security group or a private CIDR range.

### 11. [Medium] RDS database storage is not encrypted

- **Check:** RDS_UNENCRYPTED (CIS 2.3.1)
- **Resource:** `aws_db_instance.orders`
- **Location:** samples/misconfigured/main.tf.json:5
- **Evidence:** storage_encrypted is not enabled, so database files, backups and snapshots are stored in plaintext.
- **Remediation:** Enable storage encryption (KMS) -- note this requires recreating the instance from an encrypted snapshot copy.

### 12. [Medium] EBS volume is not encrypted

- **Check:** EBS_UNENCRYPTED (CIS 2.2.1)
- **Resource:** `aws_ebs_volume.scratch`
- **Location:** samples/misconfigured/main.tf.json:14
- **Evidence:** The volume does not set encrypted = true.
- **Remediation:** Enable EBS encryption (ideally account-wide by default) and recreate existing volumes from encrypted snapshot copies.

### 13. [Medium] IAM policy applies to all resources (Resource "*")

- **Check:** IAM_WILDCARD_RESOURCE (CIS 1.22)
- **Resource:** `aws_iam_policy.unscoped_read`
- **Location:** samples/misconfigured/main.tf.json:38
- **Evidence:** Policy allows ec2:DescribeInstances, rds:DescribeDBInstances on every resource in the account (Resource "*").
- **Remediation:** Replace Resource "*" with the specific ARNs the policy is meant to cover.

### 14. [Medium] S3 bucket does not enforce encryption at rest

- **Check:** S3_ENCRYPTION_DISABLED (CIS 2.1.1)
- **Resource:** `aws_s3_bucket.customer_uploads`
- **Location:** samples/misconfigured/main.tf.json:56
- **Evidence:** No server-side encryption configuration (SSE-S3 or SSE-KMS) is defined for the bucket.
- **Remediation:** Enable default server-side encryption on the bucket (SSE-S3 at minimum, SSE-KMS for regulated data).

### 15. [Low] S3 bucket access logging is not enabled

- **Check:** S3_LOGGING_DISABLED (CIS 3.6)
- **Resource:** `aws_s3_bucket.customer_uploads`
- **Location:** samples/misconfigured/main.tf.json:56
- **Evidence:** No access-logging target bucket is configured, so reads and writes to this bucket leave no audit trail.
- **Remediation:** Enable S3 server access logging and deliver logs to a separate, access-controlled log bucket.

