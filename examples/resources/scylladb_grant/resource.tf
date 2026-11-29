resource "scylladb_role" "reader" {
  role         = "app_reader"
  can_login    = false
  is_superuser = false
}

resource "scylladb_grant" "read_catalog" {
  role_name     = scylladb_role.reader.role
  privilege     = "SELECT"
  resource_type = "KEYSPACE"
  keyspace      = "catalog"
}
