output "backend_public_ip"  { value = aws_instance.backend.public_ip }
output "backend_private_ip" { value = aws_instance.backend.private_ip }
output "victim_public_ip"   { value = aws_instance.victim.public_ip }
output "victim_private_ip"  { value = aws_instance.victim.private_ip }

output "ssh_backend" { value = "ssh -i cybershield-key.pem ubuntu@${aws_instance.backend.public_ip}" }
output "ssh_victim"  { value = "ssh -i cybershield-key.pem ubuntu@${aws_instance.victim.public_ip}" }
