output "Outputs" {
  description = "Everything this repository publishes, as one object"

  value = {
    incidents = {
      table             = module.evidence.table_name
      state_machine_arn = module.workflow.state_machine_arn
      send_to_ir_action = module.signals.custom_action_arn
      topic_arn         = local.notify_topic_arn
    }
    evidence = {
      bucket         = module.evidence.bucket_name
      replica_bucket = module.evidence.replica_bucket_name
      gcp_bucket     = one(module.gcp_evidence[*].bucket_name)
      copy_function  = one(module.gcp_evidence[*].function_name)
    }
    containment = {
      functions = module.containment.function_names
    }
    access = {
      approver_policy_arn = module.access.approver_policy_arn
      analyst_policy_arn  = module.access.analyst_policy_arn
    }
    signals = {
      watched_alarms   = sort(values(local.watched_alarms))
      gcp_subscription = one(module.gcp_signals[*].subscription)
    }
    investigation = {
      athena_workgroup = one(module.investigation[*].workgroup)
    }
  }
}
