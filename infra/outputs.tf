output "lambda_refresh_name" {
  value = aws_lambda_function.refresh.function_name
}

output "lambda_refresh_arn" {
  value = aws_lambda_function.refresh.arn
}

output "ssm_lambda_refresh_arn_param" {
  value = aws_ssm_parameter.lambda_refresh_arn.name
}
