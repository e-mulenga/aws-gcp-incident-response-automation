output "subscription" {
  description = "Pub/Sub subscription"
  value       = google_pubsub_subscription.events.id
}
