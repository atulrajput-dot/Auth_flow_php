<?php
/**
 * COMMON REQUEST VERIFICATION
 * Checks stored token, auto-refreshes if expired using refresh token
 */

declare(strict_types=1);

require_once __DIR__ . '/../app_config.php';
require_once __DIR__ . '/db.php';
require_once __DIR__ . '/session_token_auth.php';

function verifyMerchantRequest(): array
{
    $shop = '';
    
    if (!empty($_SESSION['shop'])) {
        $shop = $_SESSION['shop'];
    } elseif (!empty($_GET['shop'])) {
        $shop = $_GET['shop'];
        $_SESSION['shop'] = $shop;
    } elseif (!empty($_POST['shop'])) {
        $shop = $_POST['shop'];
        $_SESSION['shop'] = $shop;
    }
    
    if (empty($shop)) {
        return ['success' => false, 'error' => 'No shop found', 'shop' => ''];
    }
    
    try {
        $pdo = getDatabaseConnection();
    } catch (Exception $e) {
        return ['success' => false, 'error' => 'Database connection failed', 'shop' => $shop];
    }
    
    $table = SHOP_TABLE;
    
    $stmt = $pdo->prepare("SELECT * FROM \"$table\" WHERE shop = :shop LIMIT 1");
    $stmt->execute([':shop' => $shop]);
    $shopData = $stmt->fetch(PDO::FETCH_ASSOC);
    
    if (!$shopData) {
        return ['success' => false, 'error' => 'Shop not installed', 'shop' => $shop];
    }
    
    // ==========================================
    // CHECK STORED TOKEN
    // ==========================================
    if (!empty($shopData['session_access_token'])) {
        
        // No expiry = permanent token, use it
        if (empty($shopData['session_access_token_expires_at'])) {
            return [
                'success' => true,
                'shop' => $shop,
                'access_token' => $shopData['session_access_token'],
                'pdo' => $pdo,
                'shop_data' => $shopData,
                'token_source' => 'stored'
            ];
        }
        
        $expiryTime = strtotime($shopData['session_access_token_expires_at']);
        $now = time();
        
        // Token is still valid
        if ($expiryTime && ($expiryTime - 120) > $now) {
            return [
                'success' => true,
                'shop' => $shop,
                'access_token' => $shopData['session_access_token'],
                'pdo' => $pdo,
                'shop_data' => $shopData,
                'token_source' => 'stored'
            ];
        }
        
        // Token EXPIRED - try to refresh using refresh token
        echo "<!-- Access token expired, trying refresh token -->\n";
        
        if (!empty($shopData['session_refresh_token'])) {
            $refreshResult = refreshOfflineToken($shop, $shopData['session_refresh_token']);
            
            if ($refreshResult['success'] && !empty($refreshResult['data']['access_token'])) {
                // Save new tokens
                persistShopSessionTokens($pdo, $table, $shop, $refreshResult['data']);
                
                echo "<!-- Token refreshed successfully -->\n";
                return [
                    'success' => true,
                    'shop' => $shop,
                    'access_token' => $refreshResult['data']['access_token'],
                    'pdo' => $pdo,
                    'shop_data' => $shopData,
                    'token_source' => 'refreshed'
                ];
            }
            
            echo "<!-- Refresh token failed -->\n";
        } else {
            echo "<!-- No refresh token available -->\n";
        }
    }
    
    // ==========================================
    // TRY SESSION TOKEN (JWT)
    // ==========================================
    $sessionToken = getBearerToken();
    if (!$sessionToken && isset($_GET['id_token'])) {
        $sessionToken = $_GET['id_token'];
    }
    
    if ($sessionToken) {
        echo "<!-- Session token found, verifying JWT -->\n";
        $jwtCheck = validateShopifySessionToken($sessionToken);
        
        if ($jwtCheck['success']) {
            echo "<!-- JWT valid, exchanging for access token -->\n";
            $exchangeResult = exchangeSessionTokenForOfflineToken($shop, $sessionToken);
            
            if ($exchangeResult['success'] && !empty($exchangeResult['data']['access_token'])) {
                persistShopSessionTokens($pdo, $table, $shop, $exchangeResult['data']);
                
                return [
                    'success' => true,
                    'shop' => $shop,
                    'access_token' => $exchangeResult['data']['access_token'],
                    'pdo' => $pdo,
                    'shop_data' => $shopData,
                    'token_source' => 'exchanged'
                ];
            }
            
            echo "<!-- Token exchange failed: " . ($exchangeResult['error'] ?? 'unknown') . " -->\n";
        } else {
            echo "<!-- JWT invalid: " . $jwtCheck['error'] . " -->\n";
        }
    } else {
        echo "<!-- No session token available -->\n";
    }
    
    // Everything failed
    return [
        'success' => false,
        'error' => 'No session token and no valid stored token. Access token expired and refresh also failed.',
        'shop' => $shop
    ];
}