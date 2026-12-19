"""Run once on the user's machine: stops the AMI from silently changing and
forcing the servers to be rebuilt on every future `terraform apply`."""
import sys
path = "main.tf"
s = open(path, encoding="utf-8").read()
if "ignore_changes" in s:
    print("already patched, nothing to do")
    sys.exit(0)

for name, anchor in [
    ("aws_instance.backend", 'resource "aws_instance" "backend" {'),
    ("aws_instance.victim", 'resource "aws_instance" "victim" {'),
]:
    if s.count(anchor) != 1:
        print(f"anchor for {name} not found or not unique, aborting")
        sys.exit(1)
    # insert a lifecycle block right before the resource's closing brace.
    start = s.index(anchor)
    depth = 0
    i = start
    while True:
        if s[i] == "{":
            depth += 1
        elif s[i] == "}":
            depth -= 1
            if depth == 0:
                break
        i += 1
    insert_at = i
    block = "\n  lifecycle {\n    ignore_changes = [ami]\n  }\n"
    s = s[:insert_at] + block + s[insert_at:]

open(path, "w", encoding="utf-8").write(s)
print("patched main.tf: both instances now keep their current AMI on future applies")
