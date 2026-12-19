# Lets the backend EC2 instance itself read CloudWatch Logs for the cloud collector,
# so it needs no AWS access keys on disk once it runs there.

resource "aws_iam_role" "backend" {
  name = "cybershield-backend-role"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "ec2.amazonaws.com" }
      Action    = "sts:AssumeRole"
    }]
  })
}

resource "aws_iam_role_policy" "backend_read_logs" {
  name = "read-cloud-logs"
  role = aws_iam_role.backend.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect = "Allow"
      Action = ["logs:FilterLogEvents", "logs:GetLogEvents", "logs:DescribeLogStreams", "logs:DescribeLogGroups"]
      Resource = [
        aws_cloudwatch_log_group.flow.arn, "${aws_cloudwatch_log_group.flow.arn}:*",
        aws_cloudwatch_log_group.trail.arn, "${aws_cloudwatch_log_group.trail.arn}:*"
      ]
    }]
  })
}

resource "aws_iam_instance_profile" "backend" {
  name = "cybershield-backend-profile"
  role = aws_iam_role.backend.name
}

output "backend_role" { value = aws_iam_role.backend.name }
