variable "region" {
  type    = string
  default = "eu-north-1"
}

variable "my_ip" {
  type        = string
  description = "Your public IP with /32, e.g. 41.35.10.20/32. Only this IP can reach SSH and the backend."
}

variable "instance_type" {
  type    = string
  default = "t3.micro"
}
