<?php
declare(strict_types=1);

require_once __DIR__ . '/app_config.php';
require_once __DIR__ . '/config/db.php';
require_once __DIR__ . '/config/session_token_auth.php';

error_reporting(E_ALL);
ini_set('display_errors', '1');

debug_log("=== Script Started ===");

session_start();

// Get shop from GET or SESSION
$shop = isset($_GET['shop']) ? $_GET['shop'] : ($_SESSION['shop'] ?? '');
debug_log("Initial shop from GET/SESSION", $shop);

// Get and validate session token
$sessionToken = getBearerToken();
debug_log("Bearer token from header", $sessionToken ? substr($sessionToken, 0, 20) . '...' : 'none');

if ($sessionToken) {
    $validatedToken = validateShopifySessionToken($sessionToken);
    debug_log("Token validation result", $validatedToken);

    if (isset($validatedToken['success']) && $validatedToken['success']) {
        $shop = $validatedToken['shop'];
        debug_log("Shop from validated token", $shop);
    }
}

// Validate shop parameter
if (!$shop) {
    debug_log("ERROR: Shop missing");
    die("Shop missing");
}

$_SESSION['shop'] = $shop;
session_write_close();

// Connect to database
try {
    $pdo = getDatabaseConnection();
    debug_log("PostgreSQL database connection successful");
} catch (Exception $e) {
    debug_log("Database connection failed", $e->getMessage());
    die("Database connection failed: " . $e->getMessage());
}

$table = SHOP_TABLE;

// Ensure table exists
ensureTableExists($pdo, $table);

// Ensure required columns exist
$requiredColumns = [
    'session_access_token' => 'TEXT',
    'session_access_token_expires_at' => 'TIMESTAMPTZ',
    'session_refresh_token' => 'TEXT',
    'session_refresh_token_expires_at' => 'TIMESTAMPTZ',
    'session_token_updated_at' => 'TIMESTAMPTZ',
    'status' => "VARCHAR(50) DEFAULT 'active'"
];
ensureColumnsExist($pdo, $table, $requiredColumns);

// Check if shop exists in database
try {
    debug_log("Checking if shop exists in PostgreSQL", $shop);
    $stmt = $pdo->prepare("SELECT * FROM \"$table\" WHERE shop = :shop");
    $stmt->execute([':shop' => $shop]);
    $data = $stmt->fetch(PDO::FETCH_ASSOC);
    debug_log("Shop data from PostgreSQL", $data);
} catch (Exception $e) {
    debug_log("Database query error", $e->getMessage());
    die("Database query error: " . $e->getMessage());
}

// Insert shop if not exists
if (!$data) {
    debug_log("Shop not found, attempting to insert into PostgreSQL");

    try {
        $now = date('Y-m-d H:i:s');

        $insertStmt = $pdo->prepare("
            INSERT INTO \"$table\" (shop, installed_at, install_date, updated_at, status)
            VALUES (:shop, :installed_at::TIMESTAMPTZ, :install_date::TIMESTAMPTZ, :updated_at::TIMESTAMPTZ, :status)
            ON CONFLICT (shop) DO NOTHING
            RETURNING id
        ");

        $result = $insertStmt->execute([
            ':shop' => $shop,
            ':installed_at' => $now,
            ':install_date' => $now,
            ':updated_at' => $now,
            ':status' => 'active'
        ]);

        $newId = $insertStmt->fetchColumn();
        debug_log("Insert result", ['success' => $result, 'returning_id' => $newId]);

        $stmt = $pdo->prepare("SELECT * FROM \"$table\" WHERE shop = :shop");
        $stmt->execute([':shop' => $shop]);
        $data = $stmt->fetch(PDO::FETCH_ASSOC);
        debug_log("Data after insert verification", $data);

        if (!$data) {
            throw new Exception("Shop record not found after insert");
        }

        debug_log("Shop inserted successfully into PostgreSQL", $shop);

    } catch (Exception $e) {
        debug_log("Insert error", ['message' => $e->getMessage(), 'code' => $e->getCode()]);
        die("Unable to bootstrap shop installation record. Error: " . $e->getMessage());
    }
}

debug_log("Shop record verified", $data);

// ============================================================
// BOOTSTRAP TOKEN ENDPOINT
// ============================================================
if (isset($_GET['bootstrap_token']) && $_GET['bootstrap_token'] == '1') {
    debug_log("=== Bootstrap token request received ===");
    header('Content-Type: application/json');

    try {
        $bootstrapToken = getBearerToken();
        debug_log("Bootstrap token from header", $bootstrapToken ? substr($bootstrapToken, 0, 20) . '...' : 'none');

        if (!$bootstrapToken && isset($_GET['id_token'])) {
            $bootstrapToken = $_GET['id_token'];
            debug_log("Bootstrap token from GET", substr($bootstrapToken, 0, 20) . '...');
        }

        if ($bootstrapToken) {
            $bootstrapToken = preg_replace('/\s+/', '', trim($bootstrapToken));
        }

        if (!$bootstrapToken) {
            debug_log("ERROR: No bootstrap token found");
            http_response_code(401);
            echo json_encode(['success' => false, 'message' => 'Missing session token']);
            exit;
        }

        $validatedBootstrap = validateShopifySessionToken($bootstrapToken);
        debug_log("Bootstrap token validation", $validatedBootstrap);

        if (!isset($validatedBootstrap['success']) || !$validatedBootstrap['success']) {
            debug_log("ERROR: Bootstrap validation failed", $validatedBootstrap);
            http_response_code(401);
            echo json_encode([
                'success' => false,
                'message' => $validatedBootstrap['error'] ?? 'Invalid session token'
            ]);
            exit;
        }

        $shop = $validatedBootstrap['shop'];
        debug_log("Shop from bootstrap validation", $shop);
        $_SESSION['shop'] = $shop;

        debug_log("Calling getValidShopAccessToken");
        $tokenState = getValidShopAccessToken($pdo, $table, $shop, $bootstrapToken);
        debug_log("Token state result", $tokenState);

        if (!isset($tokenState['success']) || !$tokenState['success']) {
            debug_log("ERROR: Token state failed", $tokenState);
            http_response_code(500);
            echo json_encode([
                'success' => false,
                'message' => $tokenState['error'] ?? 'Unable to bootstrap shop token',
                'shop' => $shop
            ]);
            exit;
        }

        $stmt = $pdo->prepare("
            SELECT session_access_token, session_refresh_token 
            FROM \"$table\" WHERE shop = :shop
        ");
        $stmt->execute([':shop' => $shop]);
        $tokenData = $stmt->fetch(PDO::FETCH_ASSOC);

        echo json_encode([
            'success' => true,
            'source' => $tokenState['source'] ?? 'bootstrap',
            'has_access_token' => !empty($tokenData['session_access_token']),
            'has_refresh_token' => !empty($tokenData['session_refresh_token']),
            'token_type' => !empty($tokenData['session_refresh_token']) ? 'offline' : 'online'
        ]);

    } catch (Exception $e) {
        debug_log("Bootstrap exception", ['message' => $e->getMessage()]);
        http_response_code(500);
        echo json_encode([
            'success' => false,
            'message' => 'Bootstrap exception',
            'error' => $e->getMessage()
        ]);
    }
    exit;
}

debug_log("=== Script Ended Normally ===");

// Get token status for display
$stmt = $pdo->prepare("
    SELECT session_access_token, session_refresh_token, 
           session_access_token_expires_at, session_refresh_token_expires_at
    FROM \"$table\" WHERE shop = :shop
");
$stmt->execute([':shop' => $shop]);
$tokenStatus = $stmt->fetch(PDO::FETCH_ASSOC);

// GET HOST PARAMETER - REQUIRED FOR NAVIGATION
$host = $_GET['host'] ?? '';
?>
<!DOCTYPE html>
<html lang="en">

<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <meta name="shopify-api-key" content="<?= htmlspecialchars(API_KEY, ENT_QUOTES, 'UTF-8') ?>">
    <title>Shopify App</title>
    <script src="https://cdn.shopify.com/shopifycloud/app-bridge.js"></script>
    <style>
        * { margin: 0; padding: 0; box-sizing: border-box; }
        body {
            font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif;
            padding: 40px 20px;
            background: #f4f6f8;
            display: flex;
            justify-content: center;
            align-items: center;
            min-height: 100vh;
        }
        .container { text-align: center; max-width: 420px; width: 100%; }
        .card {
            background: white;
            border-radius: 16px;
            padding: 40px 30px;
            box-shadow: 0 2px 12px rgba(0, 0, 0, 0.08);
        }
        .icon { font-size: 48px; margin-bottom: 15px; }
        h1 { font-size: 22px; color: #1a1a1a; margin-bottom: 5px; }
        .shop-name { color: #1976d2; font-size: 14px; font-weight: 500; margin-bottom: 25px; word-break: break-all; }
        .status-row { display: flex; justify-content: center; gap: 25px; margin-bottom: 25px; }
        .status-item { text-align: center; }
        .status-dot { width: 12px; height: 12px; border-radius: 50%; display: inline-block; margin-bottom: 5px; }
        .dot-green { background: #2e7d32; }
        .dot-red { background: #c62828; }
        .dot-orange { background: #f57c00; }
        .status-label { font-size: 11px; color: #888; text-transform: uppercase; letter-spacing: 0.5px; }
        .status-value { font-size: 13px; font-weight: 600; color: #333; }
        .btn {
            display: block;
            width: 100%;
            padding: 14px 20px;
            border: none;
            border-radius: 10px;
            font-size: 15px;
            font-weight: 600;
            cursor: pointer;
            text-decoration: none;
            margin-bottom: 10px;
            transition: all 0.2s;
        }
        .btn-primary { background: #1976d2; color: white; }
        .btn-primary:hover { background: #1565c0; transform: translateY(-1px); box-shadow: 0 4px 12px rgba(25, 118, 210, 0.3); }
        .loading-overlay {
            display: none;
            position: fixed;
            top: 0; left: 0; right: 0; bottom: 0;
            background: rgba(255, 255, 255, 0.9);
            justify-content: center;
            align-items: center;
            z-index: 1000;
        }
        .loading-overlay.show { display: flex; }
        .spinner {
            width: 40px; height: 40px;
            border: 3px solid #e0e0e0;
            border-top: 3px solid #1976d2;
            border-radius: 50%;
            animation: spin 0.8s linear infinite;
        }
        @keyframes spin { 0% { transform: rotate(0deg); } 100% { transform: rotate(360deg); } }
    </style>
</head>

<body>
    <div class="loading-overlay" id="loading">
        <div style="text-align: center;">
            <div class="spinner" style="margin: 0 auto 15px;"></div>
            <p style="color: #666;">Loading...</p>
        </div>
    </div>

    <div class="container">
        <div class="card">
            <div class="icon">🛍️</div>
            <h1>Shopify App</h1>
            <p class="shop-name"><?= htmlspecialchars($shop) ?></p>

            <div class="status-row">
                <div class="status-item">
                    <div class="status-dot <?= !empty($tokenStatus['session_access_token']) ? 'dot-green' : 'dot-red' ?>"></div>
                    <div class="status-label">Access Token</div>
                    <div class="status-value"><?= !empty($tokenStatus['session_access_token']) ? 'Ready' : 'Missing' ?></div>
                </div>
                <div class="status-item">
                    <div class="status-dot <?= !empty($tokenStatus['session_refresh_token']) ? 'dot-green' : 'dot-orange' ?>"></div>
                    <div class="status-label">Refresh Token</div>
                    <div class="status-value"><?= !empty($tokenStatus['session_refresh_token']) ? 'Ready' : 'N/A' ?></div>
                </div>
            </div>

            <!-- FIXED: Added host parameter -->
            <a href="product.php?shop=<?= urlencode($shop) ?>&host=<?= urlencode($host) ?>" class="btn btn-primary">
                📦 View Products
            </a>
        </div>
    </div>

    <script>
        (async function () {
            <?php if (empty($tokenStatus['session_access_token'])): ?>
                document.getElementById('loading').classList.add('show');
                await bootstrapTokens();
                document.getElementById('loading').classList.remove('show');
            <?php endif; ?>
        })();

        async function bootstrapTokens() {
            async function performBootstrap(sessionToken) {
                if (!sessionToken) return;
                try {
                    const shop = '<?= htmlspecialchars($shop) ?>';
                    const url = `?bootstrap_token=1&shop=${encodeURIComponent(shop)}&id_token=${encodeURIComponent(sessionToken)}`;
                    const response = await fetch(url, {
                        headers: { 'Authorization': 'Bearer ' + sessionToken }
                    });
                    const data = await response.json();
                    if (data.success && data.has_refresh_token) {
                        location.reload();
                    }
                } catch (error) {
                    console.error('Bootstrap error:', error);
                }
            }

            if (window.shopify && typeof window.shopify.idToken === 'function') {
                try {
                    const token = await window.shopify.idToken();
                    await performBootstrap(token);
                } catch (e) { }
            } else {
                const urlParams = new URLSearchParams(window.location.search);
                const token = urlParams.get('id_token');
                if (token) await performBootstrap(token);
            }
        }
    </script>
</body>

</html>