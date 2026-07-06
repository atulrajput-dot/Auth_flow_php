<?php


declare(strict_types=1);

if (!defined('APP_LOADED')) {
    exit('Direct script access not allowed.');
}

// Set timezone
date_default_timezone_set('UTC');

/**
 * Extract Bearer token from Authorization header
 */
function getBearerToken(): string
{
    $header = '';
    
    if (isset($_SERVER['HTTP_AUTHORIZATION'])) {
        $header = $_SERVER['HTTP_AUTHORIZATION'];
    } elseif (isset($_SERVER['REDIRECT_HTTP_AUTHORIZATION'])) {
        $header = $_SERVER['REDIRECT_HTTP_AUTHORIZATION'];
    } elseif (isset($_SERVER['Authorization'])) {
        $header = $_SERVER['Authorization'];
    }
    
    if (!$header) {
        $allHeaders = [];
        
        if (function_exists('getallheaders')) {
            $tmpHeaders = getallheaders();
            if (is_array($tmpHeaders)) {
                $allHeaders = $tmpHeaders;
            }
        } elseif (function_exists('apache_request_headers')) {
            $tmpHeaders = apache_request_headers();
            if (is_array($tmpHeaders)) {
                $allHeaders = $tmpHeaders;
            }
        }
        
        if (!empty($allHeaders)) {
            foreach ($allHeaders as $k => $v) {
                if (strtolower((string)$k) === 'authorization') {
                    $header = (string)$v;
                    break;
                }
            }
        }
    }
    
    if (!$header || !str_starts_with(strtolower($header), 'bearer ')) {
        return '';
    }
    
    $token = trim(substr($header, 7));
    return preg_replace('/\s+/', '', $token);
}

/**
 * Base64 URL decode
 */
function base64urlDecode(string $data): string|false
{
    $remainder = strlen($data) % 4;
    if ($remainder) {
        $padlen = 4 - $remainder;
        $data .= str_repeat('=', $padlen);
    }
    return base64_decode(strtr($data, '-_', '+/'));
}

/**
 * Timing-safe string comparison
 */
function timingSafeEquals(string $knownString, string $userString): bool
{
    if (strlen($knownString) !== strlen($userString)) {
        return false;
    }
    
    $res = 0;
    $len = strlen($knownString);
    for ($i = 0; $i < $len; $i++) {
        $res |= ord($knownString[$i]) ^ ord($userString[$i]);
    }
    return $res === 0;
}

/**
 * Validate Shopify Session Token (JWT)
 */
function validateShopifySessionToken(string $token): array
{
    if (!$token) {
        return ['success' => false, 'error' => 'Missing session token'];
    }
    
    $token = preg_replace('/\s+/', '', trim($token));
    
    $parts = explode('.', $token);
    if (count($parts) !== 3) {
        return ['success' => false, 'error' => 'Invalid session token format'];
    }
    
    $headerRaw = base64urlDecode($parts[0]);
    $payloadRaw = base64urlDecode($parts[1]);
    
    if ($headerRaw === false || $payloadRaw === false) {
        return ['success' => false, 'error' => 'Invalid session token encoding'];
    }
    
    $header = json_decode($headerRaw, true);
    $payload = json_decode($payloadRaw, true);
    
    if (!is_array($header) || !is_array($payload)) {
        return ['success' => false, 'error' => 'Invalid session token payload'];
    }
    
    if (!isset($header['alg']) || $header['alg'] !== 'HS256') {
        return ['success' => false, 'error' => 'Unsupported token algorithm'];
    }
    
    // Verify signature
    $signingInput = $parts[0] . '.' . $parts[1];
    $expectedSig = hash_hmac('sha256', $signingInput, API_SECRET, true);
    $actualSig = base64urlDecode($parts[2]);
    
    if ($actualSig === false || !timingSafeEquals($expectedSig, $actualSig)) {
        return ['success' => false, 'error' => 'Invalid token signature'];
    }
    
    // Verify timestamps
    $now = time();
    if (isset($payload['nbf']) && $now < (int)$payload['nbf']) {
        return ['success' => false, 'error' => 'Token not active yet'];
    }
    if (!isset($payload['exp']) || $now >= (int)$payload['exp']) {
        return ['success' => false, 'error' => 'Session token expired'];
    }
    
    // Verify audience
    if (!isset($payload['aud']) || $payload['aud'] !== API_KEY) {
        return ['success' => false, 'error' => 'Invalid token audience'];
    }
    
    // Extract shop from destination
    if (!isset($payload['dest'])) {
        return ['success' => false, 'error' => 'Token missing destination'];
    }
    
    $destHost = parse_url($payload['dest'], PHP_URL_HOST);
    if (!$destHost) {
        return ['success' => false, 'error' => 'Invalid destination in token'];
    }
    
    return [
        'success' => true,
        'shop' => $destHost,
        'payload' => $payload
    ];
}

/**
 * Make request to Shopify API
 * Uses form-urlencoded format (same as working old code)
 */
function shopifyTokenRequest(string $shop, array $params): array
{
    $url = 'https://' . $shop . '/admin/oauth/access_token';
    
    $ch = curl_init($url);
    curl_setopt_array($ch, [
        CURLOPT_RETURNTRANSFER => true,
        CURLOPT_POST => true,
        CURLOPT_POSTFIELDS => http_build_query($params),
        CURLOPT_HTTPHEADER => [
            'Content-Type: application/x-www-form-urlencoded',
            'Accept: application/json'
        ],
        CURLOPT_TIMEOUT => 20,
    ]);
    
    $response = curl_exec($ch);
    $httpCode = curl_getinfo($ch, CURLINFO_HTTP_CODE);
    $error = curl_error($ch);
    curl_close($ch);
    
    debug_log("Token request HTTP: $httpCode", $response);
    
    if ($error) {
        return ['success' => false, 'error' => $error, 'status' => 0];
    }
    
    $json = json_decode($response, true);
    
    if (!is_array($json)) {
        return ['success' => false, 'error' => 'Invalid token response', 'status' => $httpCode];
    }
    
    if ($httpCode >= 200 && $httpCode < 300) {
        debug_log("Token request success", [
            'has_access_token' => isset($json['access_token']),
            'has_refresh_token' => isset($json['refresh_token']),
            'expires_in' => $json['expires_in'] ?? 'not set'
        ]);
        return ['success' => true, 'data' => $json, 'status' => $httpCode];
    }
    
    $err = $json['error_description'] ?? $json['error'] ?? 'Token API request failed';
    return ['success' => false, 'error' => $err, 'status' => $httpCode, 'data' => $json];
}

/**
 * Exchange session token for OFFLINE access token
 * CRITICAL: 'expiring' => '1' requests expiring tokens with refresh token
 */
function exchangeSessionTokenForOfflineToken(string $shop, string $sessionToken): array
{
    debug_log("Exchanging session token for offline access token", ['shop' => $shop]);
    
    return shopifyTokenRequest($shop, [
        'client_id' => API_KEY,
        'client_secret' => API_SECRET,
        'grant_type' => 'urn:ietf:params:oauth:grant-type:token-exchange',
        'subject_token' => $sessionToken,
        'subject_token_type' => 'urn:ietf:params:oauth:token-type:id_token',
        'requested_token_type' => 'urn:shopify:params:oauth:token-type:offline-access-token',
        'expiring' => '1'  // KEY PARAMETER for getting refresh token
    ]);
}

/**
 * Refresh access token using refresh token
 */
function refreshOfflineToken(string $shop, string $refreshToken): array
{
    debug_log("Refreshing offline access token", ['shop' => $shop]);
    
    return shopifyTokenRequest($shop, [
        'client_id' => API_KEY,
        'client_secret' => API_SECRET,
        'grant_type' => 'refresh_token',
        'refresh_token' => $refreshToken
    ]);
}

/**
 * Ensure session token columns exist in table (PostgreSQL)
 */
function ensureSessionTokenColumns(PDO $pdo, string $table): void
{
    static $checked = [];
    
    if (isset($checked[$table])) {
        return;
    }
    
    $required = [
        'session_access_token' => 'TEXT',
        'session_access_token_expires_at' => 'TIMESTAMPTZ',
        'session_refresh_token' => 'TEXT',
        'session_refresh_token_expires_at' => 'TIMESTAMPTZ',
        'session_token_updated_at' => 'TIMESTAMPTZ'
    ];
    
    foreach ($required as $col => $type) {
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
                ':column' => $col
            ]);
            
            $exists = $stmt->fetchColumn();
            
            if (!$exists) {
                $pdo->exec("ALTER TABLE \"$table\" ADD COLUMN $col $type");
                debug_log("Added column: $col to $table");
            }
        } catch (Exception $e) {
            debug_log("Column check for $col failed: " . $e->getMessage());
        }
    }
    
    $checked[$table] = true;
}

/**
 * Save/persist session tokens to database (PostgreSQL)
 */
function persistShopSessionTokens(PDO $pdo, string $table, string $shop, array $tokenData): void
{
    $accessToken = $tokenData['access_token'] ?? null;
    $refreshToken = $tokenData['refresh_token'] ?? null;
    $expiresIn = isset($tokenData['expires_in']) ? (int)$tokenData['expires_in'] : 0;
    $refreshExpiresIn = isset($tokenData['refresh_token_expires_in']) ? (int)$tokenData['refresh_token_expires_in'] : 0;
    
    $accessExpiresAt = null;
    $refreshExpiresAt = null;
    
    if ($expiresIn > 0) {
        $accessExpiresAt = date('Y-m-d H:i:s', time() + $expiresIn);
    }
    if ($refreshExpiresIn > 0) {
        $refreshExpiresAt = date('Y-m-d H:i:s', time() + $refreshExpiresIn);
    }
    
    $currentTime = date('Y-m-d H:i:s');
    
    debug_log("Persisting tokens to PostgreSQL", [
        'shop' => $shop,
        'has_access_token' => !empty($accessToken),
        'has_refresh_token' => !empty($refreshToken),
        'access_expires' => $accessExpiresAt,
        'refresh_expires' => $refreshExpiresAt
    ]);
    
    // PostgreSQL uses double quotes for identifiers
    $stmt = $pdo->prepare("
        UPDATE \"$table\"
        SET session_access_token = :access_token,
            session_access_token_expires_at = :access_expires::TIMESTAMPTZ,
            session_refresh_token = :refresh_token,
            session_refresh_token_expires_at = :refresh_expires::TIMESTAMPTZ,
            session_token_updated_at = :token_updated::TIMESTAMPTZ,
            updated_at = :updated_at::TIMESTAMPTZ
        WHERE shop = :shop
    ");
    
    $stmt->execute([
        ':access_token' => $accessToken,
        ':access_expires' => $accessExpiresAt,
        ':refresh_token' => $refreshToken,
        ':refresh_expires' => $refreshExpiresAt,
        ':token_updated' => $currentTime,
        ':updated_at' => $currentTime,
        ':shop' => $shop
    ]);
    
    debug_log("Tokens persisted successfully to PostgreSQL");
}

/**
 * Get valid access token - MAIN FUNCTION (PostgreSQL)
 * Same logic as get_valid_shop_access_token_php53()
 */
function getValidShopAccessToken(
    PDO $pdo,
    string $table,
    string $shop,
    string $sessionToken,
    bool $forceRenew = false
): array {
    // Ensure columns exist
    ensureSessionTokenColumns($pdo, $table);
    
    // Get current token data from PostgreSQL
    $stmt = $pdo->prepare("
        SELECT session_access_token, session_access_token_expires_at, session_refresh_token
        FROM \"$table\"
        WHERE shop = :shop
        LIMIT 1
    ");
    $stmt->execute([':shop' => $shop]);
    $row = $stmt->fetch(PDO::FETCH_ASSOC);
    
    if (!$row) {
        return ['success' => false, 'error' => 'Shop not installed'];
    }
    
    debug_log("Current token state", [
        'has_access_token' => !empty($row['session_access_token']),
        'has_refresh_token' => !empty($row['session_refresh_token']),
        'access_expires' => $row['session_access_token_expires_at'] ?? 'not set'
    ]);
    
    $now = time();
    $buffer = TOKEN_BUFFER_SECONDS;
    
    // Step 1: Check if stored access token is still valid
    if (!$forceRenew && 
        !empty($row['session_access_token']) && 
        !empty($row['session_access_token_expires_at'])) {
        
        $expTs = strtotime($row['session_access_token_expires_at']);
        if ($expTs && $expTs > ($now + $buffer)) {
            debug_log("Using stored access token (valid until $expTs)");
            return [
                'success' => true,
                'access_token' => $row['session_access_token'],
                'source' => 'stored'
            ];
        }
    }
    
    // Step 2: Try to refresh using refresh token
    if (!empty($row['session_refresh_token'])) {
        debug_log("Attempting token refresh with refresh token");
        
        $refreshResult = refreshOfflineToken($shop, $row['session_refresh_token']);
        
        if ($refreshResult['success'] && isset($refreshResult['data']['access_token'])) {
            persistShopSessionTokens($pdo, $table, $shop, $refreshResult['data']);
            
            return [
                'success' => true,
                'access_token' => $refreshResult['data']['access_token'],
                'source' => 'refresh'
            ];
        }
        
        debug_log("Token refresh failed", $refreshResult);
    }
    
    // Step 3: Exchange session token for new offline token
    if ($sessionToken) {
        debug_log("Exchanging session token for new offline token");
        
        $exchangeResult = exchangeSessionTokenForOfflineToken($shop, $sessionToken);
        
        if (!$exchangeResult['success']) {
            return ['success' => false, 'error' => $exchangeResult['error']];
        }
        
        persistShopSessionTokens($pdo, $table, $shop, $exchangeResult['data']);
        
        $exchangedToken = $exchangeResult['data']['access_token'] ?? '';
        if (!$exchangedToken) {
            return ['success' => false, 'error' => 'Token exchange response missing access token'];
        }
        
        return [
            'success' => true,
            'access_token' => $exchangedToken,
            'source' => 'exchange'
        ];
    }
    
    return ['success' => false, 'error' => 'No valid token source available'];
}