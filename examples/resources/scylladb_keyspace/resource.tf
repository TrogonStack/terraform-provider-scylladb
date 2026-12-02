resource "scylladb_keyspace" "catalog" {
  name = "catalog"

  replication = {
    class = "NetworkTopologyStrategy"
    datacenters = {
      "region-a" = 3
    }
  }

  durable_writes      = true
  deletion_protection = true
}
