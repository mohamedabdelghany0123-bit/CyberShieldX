"""Run once on the user's machine: adds the IAM instance profile to the backend
EC2 resource in main.tf. Safe to run twice (it checks first)."""
import sys
path = "main.tf"
s = open(path, encoding="utf-8").read()
anchor = ('vpc_security_group_ids = [aws_security_group.backend.id]\n'
          '  key_name               = aws_key_pair.ssh.key_name')
if "iam_instance_profile" in s:
    print("already patched, nothing to do")
    sys.exit(0)
if s.count(anchor) != 1:
    print("anchor not found or not unique - main.tf may have changed, aborting")
    sys.exit(1)
s = s.replace(anchor, anchor + '\n  iam_instance_profile   = aws_iam_instance_profile.backend.name')
open(path, "w", encoding="utf-8").write(s)
print("patched main.tf")
