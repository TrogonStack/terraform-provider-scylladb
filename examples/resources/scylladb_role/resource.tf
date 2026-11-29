resource "scylladb_role" "reader" {
  role         = "app_reader"
  can_login    = false
  is_superuser = false
}
