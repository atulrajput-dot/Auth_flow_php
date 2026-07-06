<?php
/**
 * Product Page - Uses stored token, no session token required
 */

declare(strict_types=1);

require_once __DIR__ . '/config/verify_request.php';

if (session_status() === PHP_SESSION_NONE) {
    session_start();
}

$auth = verifyMerchantRequest();

if (!$auth['success']) {
    $shop = $_GET['shop'] ?? $_SESSION['shop'] ?? '';
    ?>
    <!DOCTYPE html>
    <html lang="en">
    <head>
        <meta charset="UTF-8">
        <meta name="viewport" content="width=device-width, initial-scale=1.0">
            <meta name="shopify-api-key" content="<?php echo htmlspecialchars($api_key, ENT_QUOTES, 'UTF-8'); ?>">
        <title>Authentication Required</title>
        <script src="https://cdn.shopify.com/shopifycloud/app-bridge.js"></script>
        <style>
            body { font-family: sans-serif; padding: 40px; text-align: center; background: #f4f6f8; }
            .box { background: white; max-width: 420px; margin: 40px auto; padding: 35px; border-radius: 12px; box-shadow: 0 2px 12px rgba(0,0,0,0.08); }
            .err { color: #c62828; font-size: 16px; margin-bottom: 12px; }
            .btn { display: inline-block; padding: 12px 28px; background: #1976d2; color: white; text-decoration: none; border-radius: 8px; font-weight: 600; font-size: 15px; }
            .btn:hover { background: #1565c0; }
        </style>
    </head>
    <body>
         <s-app-nav>
 
          <s-link href="/">
            Dashboard
        </s-link>

        <s-link href="/product.php">
            Products
        </s-link>
    </s-app-nav>
        <div class="box">
            <p style="font-size:40px; margin-bottom:10px;">🔐</p>
            <p class="err"><?= htmlspecialchars($auth['error']) ?></p>
            <p style="color:#666; font-size:14px; margin-bottom:20px;">
                Please go back to the main app page to refresh your authentication.
            </p>
            <a href="index.php?shop=<?= urlencode($shop) ?>" class="btn">← Back to App</a>
        </div>
    </body>
    </html>
    <?php
    exit;
}

$shop = $auth['shop'];
$accessToken = $auth['access_token'];
$pdo = $auth['pdo'];
$tokenSource = $auth['token_source'];

// Fetch products
$ch = curl_init("https://$shop/admin/api/2024-01/products.json?limit=10");
curl_setopt_array($ch, [
    CURLOPT_RETURNTRANSFER => true,
    CURLOPT_HTTPHEADER => [
        "X-Shopify-Access-Token: $accessToken",
        'Content-Type: application/json'
    ],
    CURLOPT_TIMEOUT => 30
]);

$response = curl_exec($ch);
$httpCode = curl_getinfo($ch, CURLINFO_HTTP_CODE);
curl_close($ch);
?>
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Products - <?= htmlspecialchars($shop) ?></title>
    <style>
        * { margin: 0; padding: 0; box-sizing: border-box; }
        body { font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif; padding: 20px; background: #f4f6f8; }
        .container { max-width: 700px; margin: 0 auto; }
        .header { background: white; border-radius: 12px; padding: 20px; margin-bottom: 20px; box-shadow: 0 2px 8px rgba(0,0,0,0.08); display: flex; justify-content: space-between; align-items: center; }
        .header h1 { font-size: 20px; }
        .shop { color: #1976d2; font-size: 13px; }
        .token-badge { font-size: 11px; padding: 4px 10px; border-radius: 12px; background: #e8f5e9; color: #2e7d32; font-weight: 600; }
        .back-btn { display: inline-block; padding: 8px 16px; background: #1976d2; color: white; text-decoration: none; border-radius: 8px; font-size: 13px; font-weight: 600; }
        .back-btn:hover { background: #1565c0; }
        .product-list { background: white; border-radius: 12px; padding: 20px; box-shadow: 0 2px 8px rgba(0,0,0,0.08); }
        .product-item { display: flex; justify-content: space-between; align-items: center; padding: 12px 0; border-bottom: 1px solid #f0f0f0; }
        .product-item:last-child { border-bottom: none; }
        .product-name { font-weight: 600; font-size: 15px; }
        .product-status { font-size: 11px; padding: 2px 8px; border-radius: 10px; font-weight: 500; margin-top: 3px; display: inline-block; }
        .status-active { background: #e8f5e9; color: #2e7d32; }
        .status-draft { background: #fff3e0; color: #f57c00; }
        .status-archived { background: #fce4ec; color: #c62828; }
        .product-price { font-weight: 700; font-size: 16px; color: #333; }
        .empty-box { background: white; border-radius: 12px; padding: 40px; text-align: center; color: #888; box-shadow: 0 2px 8px rgba(0,0,0,0.08); }
    </style>
</head>
<body>
    <div class="container">
        <div class="header">
            <div>
                <h1>📦 Products</h1>
                <p class="shop"><?= htmlspecialchars($shop) ?></p>
            </div>
            <div style="text-align: right;">
                <span class="token-badge">✓ <?= htmlspecialchars($tokenSource) ?></span>
                <br><br>
                <a href="index.php?shop=<?= urlencode($shop) ?>" class="back-btn">← Back</a>
            </div>
        </div>
        
        <?php if ($httpCode === 200): ?>
            <?php $data = json_decode($response, true); $products = $data['products'] ?? []; ?>
            <?php if (count($products) > 0): ?>
                <div class="product-list">
                    <?php foreach ($products as $product): ?>
                        <div class="product-item">
                            <div>
                                <div class="product-name"><?= htmlspecialchars($product['title']) ?></div>
                                <span class="product-status status-<?= htmlspecialchars($product['status']) ?>">
                                    <?= htmlspecialchars(ucfirst($product['status'])) ?>
                                </span>
                            </div>
                            <div class="product-price">
                                $<?= htmlspecialchars($product['variants'][0]['price'] ?? '0.00') ?>
                            </div>
                        </div>
                    <?php endforeach; ?>
                </div>
            <?php else: ?>
                <div class="empty-box">
                    <p style="font-size:40px; margin-bottom:10px;">📭</p>
                    <p>No products found in this store.</p>
                </div>
            <?php endif; ?>
        <?php else: ?>
            <div class="empty-box">
                <p style="color:#c62828;">❌ API Error (HTTP <?= $httpCode ?>)</p>
            </div>
        <?php endif; ?>
    </div>
</body>
</html>