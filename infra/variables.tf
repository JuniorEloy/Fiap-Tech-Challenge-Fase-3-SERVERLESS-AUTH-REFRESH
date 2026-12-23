variable "aws_region" {
  description = "Região AWS"
  type        = string
  default     = "us-east-1"
}

variable "project_name" {
  description = "Prefixo dos recursos"
  type        = string
  default     = "mecanicar"
}

variable "jwt_issuer" {
  description = "Claim iss do JWT"
  type        = string
  default     = "oficina-api"
}

variable "jwt_audience" {
  description = "Claim aud do JWT"
  type        = string
  default     = "oficina-web"
}
