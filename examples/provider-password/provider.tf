provider "scylladb" {
  host         = "db.example.org:9142"
  ca_cert_file = var.ca_file
  auth_mode    = "password"
  auth_password = {
    username_file = var.username_file
    password_file = var.password_file
  }
}
