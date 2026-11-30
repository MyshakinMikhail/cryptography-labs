using Microsoft.Data.Sqlite;

namespace Vault.Server;

sealed class Store
{
    private readonly string connectionString;
    public string Objects { get; }

    public Store(string home)
    {
        Objects = Directory.CreateDirectory(Path.Combine(home, "objects")).FullName;
        connectionString = new SqliteConnectionStringBuilder
        {
            DataSource = Path.Combine(home, "vault.db"), ForeignKeys = true
        }.ToString();
        using var db = Connect();
        using var schema = Command(db, """
            PRAGMA journal_mode=WAL;
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY, login TEXT NOT NULL UNIQUE, hash TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS sessions (
                hash TEXT PRIMARY KEY, owner INTEGER NOT NULL REFERENCES users(id), expires INTEGER NOT NULL);
            CREATE TABLE IF NOT EXISTS files (
                id TEXT PRIMARY KEY, owner INTEGER NOT NULL REFERENCES users(id),
                path TEXT NOT NULL, size INTEGER NOT NULL, UNIQUE(owner, path));
            """);
        schema.ExecuteNonQuery();
        // A process lock held by Program ensures no uploads are running during recovery.
        foreach (var file in Directory.EnumerateFiles(Objects, "*.blob"))
        {
            var id = Path.GetFileNameWithoutExtension(file);
            if (!Guid.TryParseExact(id, "N", out _)) continue;
            using var exists = Command(db, "SELECT 1 FROM files WHERE id=$id", ("$id", id));
            if (exists.ExecuteScalar() is null) File.Delete(file);
        }
    }

    public SqliteConnection Connect()
    {
        var db = new SqliteConnection(connectionString);
        db.Open();
        return db;
    }

    public string Blob(string id) => Path.Combine(Objects, id + ".blob");

    public static SqliteCommand Command(SqliteConnection db, string sql, params (string Name, object Value)[] values)
    {
        var cmd = db.CreateCommand();
        cmd.CommandText = sql;
        foreach (var (name, value) in values) cmd.Parameters.AddWithValue(name, value);
        return cmd;
    }
}
