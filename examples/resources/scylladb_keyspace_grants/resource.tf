resource "scylladb_role" "reader" {
  role         = "app_reader"
  can_login    = false
  is_superuser = false
}

resource "scylladb_keyspace_grants" "catalog" {
  keyspace = "catalog"

  grant {
    role       = scylladb_role.reader.role
    privileges = ["SELECT"]
  }
}
