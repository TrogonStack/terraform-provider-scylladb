provider "scylladb" {
  auth_mode    = "certificate"
  host         = "db.example.org:9142"
  ca_cert_file = var.ca_file
  auth_tls = {
    cert_file = var.certificate_file
    key_file  = var.private_key_file
  }
}
