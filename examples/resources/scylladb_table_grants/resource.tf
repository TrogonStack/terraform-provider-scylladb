resource "scylladb_role" "reader" {
  role         = "app_reader"
  can_login    = false
  is_superuser = false
}

resource "scylladb_table_grants" "products" {
  keyspace = "catalog"
  table    = "products"

  grant {
    role       = scylladb_role.reader.role
    privileges = ["SELECT"]
  }
}
