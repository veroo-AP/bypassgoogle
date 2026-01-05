<?php
// Konfigurasi keamanan
define('ENCRYPTION_KEY', 'google-veryfii-byfinz-xc32'); // Ganti dengan key unik
define('ALLOWED_IPS', []); // Array IP yang diizinkan (kosong untuk semua)
define('MAX_ATTEMPTS_PER_HOUR', 10); // Rate limiting
define('SESSION_TIMEOUT', 3600); // Timeout session dalam detik

// Rate limiting function
function checkRateLimit($ip, $action) {
    $cacheFile = __DIR__ . '/cache/ratelimit_' . date('Y-m-d-H') . '.json';
    
    if (!file_exists($cacheFile)) {
        file_put_contents($cacheFile, json_encode([]));
    }
    
    $data = json_decode(file_get_contents($cacheFile), true);
    
    if (!isset($data[$ip])) {
        $data[$ip] = [];
    }
    
    if (!isset($data[$ip][$action])) {
        $data[$ip][$action] = 0;
    }
    
    $data[$ip][$action]++;
    
    file_put_contents($cacheFile, json_encode($data));
    
    return $data[$ip][$action] <= MAX_ATTEMPTS_PER_HOUR;
}

// IP whitelist check
function isIPAllowed($ip) {
    if (empty(ALLOWED_IPS)) {
        return true;
    }
    
    return in_array($ip, ALLOWED_IPS);
}

// Create necessary directories
function createDirectories() {
    $dirs = ['logs', 'cache', 'sessions'];
    
    foreach ($dirs as $dir) {
        $path = __DIR__ . '/' . $dir;
        if (!is_dir($path)) {
            mkdir($path, 0755, true);
        }
    }
}

// Initialize directories
createDirectories();
?>