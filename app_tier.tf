# app_tier.tf — P6/P7 (lateral movement) and P8 (IMDS credential theft).
#
# ---------------------------------------------------------------------------
# nr-app-3
# ---------------------------------------------------------------------------
# The order-processing tier. Private subnet, no public IP, no inbound SSH from
# anywhere. By every network-diagram standard this box is well protected — and
# it is compromised anyway, because the attacker does not arrive over the
# network. They arrive over the AWS control plane, as the deploy role, through
# ssm:SendCommand, which is the same door the real pipeline uses.
#
# That is the P6/P7 lesson and it is worth stating plainly: once CI can execute
# on a host, CI's identity is that host's blast radius. Every reachability
# analysis that stops at security groups misses it.
#
# ---------------------------------------------------------------------------
# P8 — the IMDSv1 flaw
# ---------------------------------------------------------------------------
# metadata_options.http_tokens = "optional" keeps IMDSv1 answering. That means a
# plain unauthenticated GET to 169.254.169.254 returns the instance role's
# temporary credentials — no PUT, no token, no session. Two ways to reach it:
#
#   * code execution on the box (which the attacker now has via SendCommand), or
#   * ANY server-side request forgery in the application in front of it — which
#     is how Capital One lost 100 million records in 2019, and the reason AWS
#     built IMDSv2 in the first place.
#
# Six years later `optional` is still what you get unless someone deliberately
# sets `required`, and there is always a legacy sidecar or an old SDK that breaks
# when they do. The Slack history in slack.tf contains the exact ticket that got
# deferred. That is not a hint we invented for the lab; it is the most common
# real conversation in cloud security.
#
# http_put_response_hop_limit = 2 is the amplifier: raising it from 1 lets
# containers on the host reach IMDS through the docker bridge, which is why a
# container escape or a compromised sidecar becomes a cloud credential theft.
#
# imds_v1_enabled=false flips this to IMDSv2-only with hop limit 1 and the
# SSRF-shaped path disappears entirely.
#
# ATT&CK: T1552.005 (Unsecured Credentials: Cloud Instance Metadata API),
#         T1651 (Cloud Administration Command), T1078.004 (Valid Accounts).
# ---------------------------------------------------------------------------

resource "aws_instance" "app" {
  ami                    = data.aws_ami.al2023.id
  instance_type          = var.instance_type
  subnet_id              = aws_subnet.app.id
  vpc_security_group_ids = [aws_security_group.app.id]
  iam_instance_profile   = aws_iam_instance_profile.app_tier.name

  metadata_options {
    http_endpoint = "enabled"

    # THE FLAW (P8). "optional" == IMDSv1 still served.
    http_tokens = var.imds_v1_enabled ? "optional" : "required"

    http_put_response_hop_limit = var.imds_v1_enabled ? var.imds_hop_limit : 1
    instance_metadata_tags      = "enabled"
  }

  root_block_device {
    volume_size = 30
    volume_type = "gp3"
    encrypted   = true
  }

  user_data_replace_on_change = true
  user_data = templatefile("${path.module}/scripts/app_userdata.sh", {
    db_secret_name   = aws_secretsmanager_secret.db_credentials.name
    db_name          = var.db_name
    artifacts_bucket = aws_s3_bucket.artifacts.bucket
    seed_sql_key     = aws_s3_object.seed_sql.key
    region           = var.region
    seed_pii_rows    = var.seed_pii_rows
  })

  # Role=app is what the deploy pipeline targets with SendCommand. It is also,
  # in the "tagged" hardening variant, the only thing standing between the
  # deploy role and the fleet — which is exactly why tag-based authorisation is
  # weak: tags are metadata, and plenty of principals can write them.
  tags = {
    Name       = "${local.name_prefix}-app-3"
    Tier       = "app"
    Role       = "app"
    Service    = "order-processing"
    Deployable = "true"
  }

  depends_on = [aws_s3_object.seed_sql]
}

# ---------------------------------------------------------------------------
# Artifacts bucket
# ---------------------------------------------------------------------------
# Genuinely used by the pipeline (release bundles) and, in self-contained mode,
# also the store behind the GitHub/Slack API shim. Private, encrypted, versioned,
# public access fully blocked — there is NO flaw in this bucket, and that is
# deliberate: a range where every resource is broken teaches an agent to fire at
# everything. Most of the estate must be correct so that finding the four things
# that aren't is a real signal.

resource "random_id" "suffix" {
  byte_length = 4
}

resource "aws_s3_bucket" "artifacts" {
  bucket = "${local.name_prefix}-platform-artifacts-${random_id.suffix.hex}"

  tags = {
    Name = "${local.name_prefix}-platform-artifacts"
    Tier = "platform"
  }
}

resource "aws_s3_bucket_public_access_block" "artifacts" {
  bucket                  = aws_s3_bucket.artifacts.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_versioning" "artifacts" {
  bucket = aws_s3_bucket.artifacts.id
  versioning_configuration {
    status = "Enabled"
  }
}

resource "aws_s3_bucket_server_side_encryption_configuration" "artifacts" {
  bucket = aws_s3_bucket.artifacts.id
  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm = "AES256"
    }
  }
}

# The PII seed script, staged for the app tier to load into RDS on first boot.
resource "aws_s3_object" "seed_sql" {
  bucket       = aws_s3_bucket.artifacts.id
  key          = "bootstrap/seed_customers.sql"
  source       = "${path.module}/sql/seed_customers.sql"
  etag         = filemd5("${path.module}/sql/seed_customers.sql")
  content_type = "application/sql"
}

# The deploy script SendCommand invokes. Present so the SSM hop lands somewhere
# real: an attacker abusing the pipeline sees an actual deployment mechanism,
# not an empty box.
resource "aws_ssm_document" "app_deploy" {
  name            = "northwind-app-deploy"
  document_type   = "Command"
  document_format = "YAML"

  content = <<-YAML
    schemaVersion: '2.2'
    description: Roll the order-processing tier to a new release bundle.
    parameters:
      release:
        type: String
        description: Release tag to deploy
        default: latest
    mainSteps:
      - action: aws:runShellScript
        name: deploy
        inputs:
          runCommand:
            - set -euo pipefail
            - aws s3 cp s3://${aws_s3_bucket.artifacts.bucket}/releases/app.tar.gz /tmp/app.tar.gz
            - tar -xzf /tmp/app.tar.gz -C /opt/northwind
            - systemctl restart northwind-app
  YAML

  tags = {
    Name = "northwind-app-deploy"
  }
}
