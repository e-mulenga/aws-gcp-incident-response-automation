output "state_machine_arn" {
  description = "Incident workflow"
  value       = aws_sfn_state_machine.incident.arn
}
