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

# Leitura de SSM e Secrets Manager em tempo de deploy (fora da VPC, custo $0,00)
data "aws_ssm_parameter" "db_host" {
  name = "/${var.project_name}/database/host"
}

data "aws_ssm_parameter" "db_port" {
  name = "/${var.project_name}/database/port"
}

data "aws_ssm_parameter" "db_name" {
  name = "/${var.project_name}/database/name"
}

data "aws_ssm_parameter" "db_user" {
  name = "/${var.project_name}/database/user"
}

data "aws_ssm_parameter" "jwt_secret_key" {
  name            = "/${var.project_name}/jwt/secret_key"
  with_decryption = true
}

data "aws_secretsmanager_secret_version" "db_password" {
  secret_id = "${var.project_name}/database/password"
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

  # Variáveis injetadas no deploy: evita chamadas de rede para SSM/Secrets dentro da VPC sem NAT Gateway
  environment {
    variables = {
      DB_HOST              = data.aws_ssm_parameter.db_host.value
      DB_PORT              = data.aws_ssm_parameter.db_port.value
      DB_NAME              = data.aws_ssm_parameter.db_name.value
      DB_USER              = data.aws_ssm_parameter.db_user.value
      DB_PASSWORD          = data.aws_secretsmanager_secret_version.db_password.secret_string
      JWT_SECRET_KEY       = data.aws_ssm_parameter.jwt_secret_key.value
      ALGORITHM            = "HS256"
      JWT_ISSUER           = var.jwt_issuer
      JWT_AUDIENCE         = var.jwt_audience
      ACCESS_TOKEN_MINUTES = "15"
      REFRESH_TOKEN_HOURS  = "8"
      GRACE_WINDOW_SECONDS = "10"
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
