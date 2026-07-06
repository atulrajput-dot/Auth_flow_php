<?php

declare(strict_types=1);

// Shopify App Configuration
$api_key = "";
$api_secret = "";
$app_url = "";

// Database Configuration (PostgreSQL)
$db_host = "";
$db_port = "";
$db_user = "";
$db_pass = "";
$db_name = "";

// Prefix for database tables (if any)
$prefix = "";

// Application Constants
define('APP_LOADED', true);
define('API_KEY', $api_key);
define('API_SECRET', $api_secret);
define('APP_URL', $app_url);
define('TOKEN_BUFFER_SECONDS', 120); // 2 minutes buffer

// Table name
define('SHOP_TABLE', 'shopify_app');

// Debug mode
define('DEBUG_MODE', true);
define('DEBUG_LOG_FILE', '/var/www/html/My PHP Project/shopify-auth/debug_log.txt');

/**
 * Debug logging function
 */
function debug_log(string $message, mixed $data = null): void
{
    if (!DEBUG_MODE) {
        return;
    }
    
    $logFile = DEBUG_LOG_FILE;
    $timestamp = date('Y-m-d H:i:s');
    $logEntry = "[{$timestamp}] " . $message;
    
    if ($data !== null) {
        $logEntry .= " - " . print_r($data, true);
    }
    
    $logEntry .= PHP_EOL;
    file_put_contents($logFile, $logEntry, FILE_APPEND);
}