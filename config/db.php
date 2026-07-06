<?php
declare(strict_types=1);

require_once dirname(__DIR__) . '/app_config.php';
function getDatabaseConnection(): PDO
{
    static $pdo = null;
    
    if ($pdo instanceof PDO) {
        return $pdo;
    }
    
    try {
        global $db_host, $db_port, $db_user, $db_pass, $db_name;
        
        $host = $db_host ?? 'localhost';
        $port = $db_port ?? '5432';
        $username = $db_user ?? 'postgres';
        $password = $db_pass ?? '';
        $dbName = $db_name ?? 'shopify';
        
        $dsn = sprintf(
            'pgsql:host=%s;port=%s;dbname=%s',
            $host,
            $port,
            $dbName
        );
        
        $pdo = new PDO(
            $dsn,
            $username,
            $password,
            [
                PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION,
                PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
                PDO::ATTR_EMULATE_PREPARES => false,
                PDO::ATTR_PERSISTENT => false,
            ]
        );
        
        debug_log("PostgreSQL database connection established");
        
        return $pdo;
        
    } catch (PDOException $e) {
        debug_log("Database connection failed", $e->getMessage());
        
        die(json_encode([
            "status" => 500,
            "msg" => $e->getMessage() . ", Some Error Occurred Please try Reloading the Page",
        ]));
    }
}

/**
 * Create table if not exists (PostgreSQL)
 */
function ensureTableExists(PDO $pdo, string $table): void
{
    debug_log("Ensuring table exists: $table");
    
    try {
        // Check if table exists in PostgreSQL
        $stmt = $pdo->prepare("
            SELECT EXISTS (
                SELECT FROM information_schema.tables 
                WHERE table_schema = 'public' 
                AND table_name = :table
            )
        ");
        $stmt->execute([':table' => $table]);
        $exists = $stmt->fetchColumn();
        
        if ($exists) {
            debug_log("Table already exists: $table");
            return;
        }
    } catch (Exception $e) {
        debug_log("Error checking table: " . $e->getMessage());
    }
    
    $createTableSQL = "
        CREATE TABLE IF NOT EXISTS \"$table\" (
            id SERIAL PRIMARY KEY,
            shop VARCHAR(255) NOT NULL UNIQUE,
            session_access_token TEXT,
            session_access_token_expires_at TIMESTAMPTZ,
            session_refresh_token TEXT,
            session_refresh_token_expires_at TIMESTAMPTZ,
            session_token_updated_at TIMESTAMPTZ,
            installed_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
            install_date TIMESTAMPTZ DEFAULT CURRENT_TIMESTAMP,
            updated_at TIMESTAMPTZ DEFAULT CURRENT_TIMESTAMP,
            status VARCHAR(50) DEFAULT 'active'
        );
        
        CREATE INDEX IF NOT EXISTS idx_shop ON \"$table\" (shop);
    ";
    
    try {
        $pdo->exec($createTableSQL);
        debug_log("Table created successfully: $table");
    } catch (Exception $e) {
        debug_log("Table creation failed: " . $e->getMessage());
        throw new Exception("Unable to create shop table: " . $e->getMessage());
    }
}

/**
 * Ensure required columns exist in table (PostgreSQL)
 */
function ensureColumnsExist(PDO $pdo, string $table, array $requiredColumns): void
{
    foreach ($requiredColumns as $column => $definition) {
        try {
            // Check if column exists in PostgreSQL
            $stmt = $pdo->prepare("
                SELECT EXISTS (
                    SELECT FROM information_schema.columns 
                    WHERE table_schema = 'public' 
                    AND table_name = :table
                    AND column_name = :column
                )
            ");
            $stmt->execute([
                ':table' => $table,
                ':column' => $column
            ]);
            
            $exists = $stmt->fetchColumn();
            
            if (!$exists) {
                $pdo->exec("ALTER TABLE \"$table\" ADD COLUMN $column $definition");
                debug_log("Added column: $column to $table");
            }
        } catch (Exception $e) {
            debug_log("Column check/add error for $column: " . $e->getMessage());
        }
    }
}