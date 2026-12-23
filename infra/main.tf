data "aws_vpc" "default" {
  default = true
}

data "aws_subnets" "default" {
  filter {
    name   = "vpc-id"
    values = [data.aws_vpc.default.id]
  }
}

data "aws_iam_role" "lab_role" {
  name = "LabRole"
}

# Security Group da Lambda dentro da VPC (o SG do RDS já libera 5432 para o CIDR da VPC)
resource "aws_security_group" "lambda_refresh_sg" {
  name        = "${var.project_name}-lambda-refresh-sg"
  description = "Security Group da Lambda de refresh para acessar o RDS"
  vpc_id      = data.aws_vpc.default.id

  egress {
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = ["0.0.0.0/0"]
  }
}

data "archive_file" "lambda_zip" {
  type        = "zip"
  source_dir  = "${path.module}/../build"
  output_path = "${path.module}/lambda_refresh.zip"
}

resource "aws_cloudwatch_log_group" "lambda_refresh" {
  name              = "/aws/lambda/${var.project_name}-auth-refresh"
  retention_in_days = 7
}

resource "aws_lambda_function" "refresh" {
  function_name    = "${var.project_name}-auth-refresh"
  role             = data.aws_iam_role.lab_role.arn
  handler          = "handler.handler"
  runtime          = "python3.12"
  architectures    = ["x86_64"]
  filename         = data.archive_file.lambda_zip.output_path
  source_code_hash = data.archive_file.lambda_zip.output_base64sha256
  timeout          = 15
  memory_size      = 256

  vpc_config {
    subnet_ids         = data.aws_subnets.default.ids
    security_group_ids = [aws_security_group.lambda_refresh_sg.id]
  }

  # Variáveis mínimas: valores sensíveis e de conexão são lidos do SSM e Secrets Manager
  environment {
    variables = {
      SSM_DB_PREFIX           = "/${var.project_name}/database"
      SECRET_DB_PASSWORD_NAME = "${var.project_name}/database/password"
      SSM_JWT_SECRET_KEY      = "/${var.project_name}/jwt/secret_key"
      ALGORITHM               = "HS256"
      JWT_ISSUER              = var.jwt_issuer
      JWT_AUDIENCE            = var.jwt_audience
      ACCESS_TOKEN_MINUTES    = "15"
      REFRESH_TOKEN_HOURS     = "8"
      GRACE_WINDOW_SECONDS    = "10"
    }
  }

  depends_on = [aws_cloudwatch_log_group.lambda_refresh]
}

# Salva o ARN no SSM para o Terraform do API Gateway consumir depois
resource "aws_ssm_parameter" "lambda_refresh_arn" {
  name  = "/${var.project_name}/lambda/refresh_arn"
  type  = "String"
  value = aws_lambda_function.refresh.arn
}
