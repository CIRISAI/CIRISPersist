# DROPS EVERY DATABASE of the server on port 5433 but its own three. Only for a throwaway server.
# every database but the server's own goes; one empty database for the next set
P="psql -h 127.0.0.1 -p 5433 -U ciris -d postgres -Atq"
for d in $($P -c "select datname from pg_database where datname not in ('postgres','template0','template1')"); do $P -c "drop database if exists \"$d\" with (force)"; done
$P -c 'create database ciris_persist_test'
