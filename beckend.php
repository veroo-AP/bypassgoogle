<?php
// Konfigurasi keamanan
header('Content-Type: application/json');
header('Access-Control-Allow-Origin: *');
header('Access-Control-Allow-Methods: POST, GET, OPTIONS');
header('Access-Control-Allow-Headers: Content-Type, Authorization, X-Requested-With');
header('X-Content-Type-Options: nosniff');
header('X-Frame-Options: DENY');
header('X-XSS-Protection: 1; mode=block');

// Inisialisasi session dengan keamanan tinggi
session_start([
    'cookie_httponly' => true,
    'cookie_secure' => true,
    'cookie_samesite' => 'Strict',
    'use_strict_mode' => true,
    'use_cookies' => true,
    'use_only_cookies' => true,
    'cookie_lifetime' => 3600,
    'gc_maxlifetime' => 3600
]);

// Validasi request
if ($_SERVER['REQUEST_METHOD'] === 'OPTIONS') {
    exit(0);
}

require_once 'config.php'; // File konfigurasi

// Fungsi untuk logging
function logActivity($action, $data) {
    $logFile = __DIR__ . '/logs/recovery_logs_' . date('Y-m-d') . '.log';
    $logData = [
        'timestamp' => date('Y-m-d H:i:s'),
        'action' => $action,
        'ip' => $_SERVER['REMOTE_ADDR'],
        'user_agent' => $_SERVER['HTTP_USER_AGENT'] ?? 'Unknown',
        'data' => $data
    ];
    file_put_contents($logFile, json_encode($logData) . PHP_EOL, FILE_APPEND | LOCK_EX);
}

// Fungsi untuk validasi input
function validateInput($input, $type = 'email') {
    switch($type) {
        case 'email':
            return filter_var($input, FILTER_VALIDATE_EMAIL) !== false;
        case 'phone':
            return preg_match('/^[\+]?[0-9]{10,15}$/', $input);
        case 'password':
            return strlen($input) >= 6;
        case 'device':
            return !empty(trim($input));
        default:
            return false;
    }
}

// Fungsi untuk generate token
function generateToken($length = 32) {
    return bin2hex(random_bytes($length));
}

// Fungsi untuk enkripsi data
function encryptData($data, $key = null) {
    if ($key === null) {
        $key = ENCRYPTION_KEY;
    }
    $iv = openssl_random_pseudo_bytes(16);
    $encrypted = openssl_encrypt(
        json_encode($data),
        'AES-256-CBC',
        $key,
        0,
        $iv
    );
    return base64_encode($iv . $encrypted);
}

// Fungsi untuk dekripsi data
function decryptData($encrypted, $key = null) {
    if ($key === null) {
        $key = ENCRYPTION_KEY;
    }
    $data = base64_decode($encrypted);
    $iv = substr($data, 0, 16);
    $encryptedData = substr($data, 16);
    $decrypted = openssl_decrypt(
        $encryptedData,
        'AES-256-CBC',
        $key,
        0,
        $iv
    );
    return json_decode($decrypted, true);
}

// Fungsi untuk membuat request ke Google
function makeGoogleRequest($url, $method = 'GET', $data = null, $headers = [], $cookies = []) {
    $ch = curl_init();
    
    $options = [
        CURLOPT_URL => $url,
        CURLOPT_RETURNTRANSFER => true,
        CURLOPT_FOLLOWLOCATION => true,
        CURLOPT_MAXREDIRS => 5,
        CURLOPT_TIMEOUT => 30,
        CURLOPT_CONNECTTIMEOUT => 10,
        CURLOPT_SSL_VERIFYPEER => true,
        CURLOPT_SSL_VERIFYHOST => 2,
        CURLOPT_ENCODING => '',
        CURLOPT_USERAGENT => 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36',
        CURLOPT_REFERER => 'https://accounts.google.com/',
        CURLOPT_HEADER => true,
        CURLOPT_HTTP_VERSION => CURL_HTTP_VERSION_1_1,
    ];
    
    // Tambahkan cookies jika ada
    if (!empty($cookies)) {
        $cookieString = '';
        foreach ($cookies as $name => $value) {
            $cookieString .= "$name=$value; ";
        }
        $options[CURLOPT_COOKIE] = trim($cookieString);
    }
    
    // Set method dan data
    if ($method === 'POST') {
        $options[CURLOPT_POST] = true;
        if ($data) {
            $options[CURLOPT_POSTFIELDS] = is_array($data) ? http_build_query($data) : $data;
        }
    }
    
    // Tambahkan headers
    $defaultHeaders = [
        'Accept: text/html,application/xhtml+xml,application/xml;q=0.9,image/webp,*/*;q=0.8',
        'Accept-Language: id-ID,id;q=0.9,en-US;q=0.8,en;q=0.7',
        'Cache-Control: no-cache',
        'Pragma: no-cache',
        'Connection: keep-alive',
        'Upgrade-Insecure-Requests: 1',
    ];
    
    $allHeaders = array_merge($defaultHeaders, $headers);
    $options[CURLOPT_HTTPHEADER] = $allHeaders;
    
    curl_setopt_array($ch, $options);
    
    $response = curl_exec($ch);
    $error = curl_error($ch);
    $info = curl_getinfo($ch);
    
    if ($error) {
        curl_close($ch);
        return [
            'success' => false,
            'error' => $error
        ];
    }
    
    $headerSize = curl_getinfo($ch, CURLINFO_HEADER_SIZE);
    $headers = substr($response, 0, $headerSize);
    $body = substr($response, $headerSize);
    
    curl_close($ch);
    
    // Ekstrak cookies dari headers
    preg_match_all('/^Set-Cookie:\s*([^;]*)/mi', $headers, $matches);
    $responseCookies = [];
    foreach($matches[1] as $item) {
        parse_str($item, $cookie);
        $responseCookies = array_merge($responseCookies, $cookie);
    }
    
    // Ekstrak semua headers
    $headerLines = explode("\r\n", $headers);
    $responseHeaders = [];
    foreach ($headerLines as $line) {
        if (strpos($line, ': ') !== false) {
            list($key, $value) = explode(': ', $line, 2);
            $responseHeaders[strtolower($key)] = $value;
        }
    }
    
    return [
        'success' => true,
        'body' => $body,
        'headers' => $responseHeaders,
        'cookies' => $responseCookies,
        'info' => $info
    ];
}

// Fungsi untuk mengekstrak parameter dari HTML Google
function extractGoogleParameters($html) {
    $result = [
        'hidden_inputs' => [],
        'parameters' => [],
        'has_password_page' => false,
        'has_device_page' => false,
        'action_url' => '',
        'challenges' => []
    ];
    
    // Ekstrak semua input hidden
    preg_match_all('/<input[^>]*type=["\']hidden["\'][^>]*>/i', $html, $matches);
    foreach ($matches[0] as $input) {
        preg_match('/name=["\']([^"\']*)["\']/', $input, $nameMatch);
        preg_match('/value=["\']([^"\']*)["\']/', $input, $valueMatch);
        
        if ($nameMatch && $valueMatch) {
            $name = $nameMatch[1];
            $value = $valueMatch[1];
            $result['hidden_inputs'][$name] = $value;
            
            // Simpan parameter penting
            if (in_array($name, ['TL', 'dsh', 'cid', 'flowName', 'hl', 'ifkv'])) {
                $result['parameters'][$name] = $value;
            }
        }
    }
    
    // Ekstrak parameter dari URL dalam script
    preg_match_all('/["\'](TL|dsh|cid|flowName|hl|ifkv)["\']\s*:\s*["\']([^"\']+)["\']/', $html, $paramMatches, PREG_SET_ORDER);
    foreach ($paramMatches as $match) {
        $result['parameters'][$match[1]] = $match[2];
    }
    
    // Cari form action
    preg_match('/<form[^>]*action=["\']([^"\']+)["\'][^>]*>/i', $html, $actionMatch);
    if ($actionMatch) {
        $result['action_url'] = $actionMatch[1];
    }
    
    // Deteksi jenis halaman
    $result['has_password_page'] = strpos($html, 'inputPassword') !== false || 
                                  strpos($html, 'password') !== false;
    
    $result['has_device_page'] = strpos($html, 'deviceName') !== false || 
                                strpos($html, 'challenge/dp') !== false;
    
    // Ekstrak challenges jika ada
    preg_match_all('/"challenges"\s*:\s*(\[[^\]]+\])/', $html, $challengeMatches);
    if ($challengeMatches[1]) {
        $result['challenges'] = json_decode($challengeMatches[1][0], true);
    }
    
    return $result;
}

// Fungsi untuk mengekstrak cookies dari string
function parseCookies($cookieString) {
    $cookies = [];
    $pairs = explode(';', $cookieString);
    
    foreach ($pairs as $pair) {
        $pair = trim($pair);
        if (empty($pair)) continue;
        
        list($name, $value) = explode('=', $pair, 2);
        $cookies[$name] = $value;
    }
    
    return $cookies;
}

// Main API handler
if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $input = json_decode(file_get_contents('php://input'), true);
    $action = $input['action'] ?? '';
    
    // Generate CSRF token jika belum ada
    if (!isset($_SESSION['csrf_token'])) {
        $_SESSION['csrf_token'] = generateToken();
    }
    
    // Validasi CSRF token
    if (!isset($input['csrf_token']) || $input['csrf_token'] !== $_SESSION['csrf_token']) {
        http_response_code(403);
        echo json_encode([
            'success' => false,
            'error' => 'Invalid CSRF token',
            'csrf_token' => $_SESSION['csrf_token']
        ]);
        exit;
    }
    
    switch ($action) {
        case 'init_session':
            // Inisialisasi session baru
            $sessionId = generateToken();
            $_SESSION['recovery_session'] = [
                'id' => $sessionId,
                'created_at' => time(),
                'data' => []
            ];
            
            logActivity('session_init', ['session_id' => $sessionId]);
            
            echo json_encode([
                'success' => true,
                'session_id' => $sessionId,
                'csrf_token' => $_SESSION['csrf_token']
            ]);
            break;
            
        case 'check_account':
            // Validasi input
            $identifier = $input['identifier'] ?? '';
            $validationType = validateInput($identifier, 'email') ? 'email' : 
                             (validateInput($identifier, 'phone') ? 'phone' : false);
            
            if (!$validationType) {
                echo json_encode([
                    'success' => false,
                    'error' => 'Invalid identifier format'
                ]);
                break;
            }
            
            logActivity('check_account', [
                'identifier' => substr($identifier, 0, 3) . '...',
                'type' => $validationType
            ]);
            
            // Request ke Google Recovery Identifier
            $response = makeGoogleRequest('https://accounts.google.com/v3/signin/recoveryidentifier', 'GET', null, [
                'Accept: text/html,application/xhtml+xml,application/xml;q=0.9,image/webp,*/*;q=0.8',
                'Accept-Language: id-ID,id;q=0.9,en-US;q=0.8,en;q=0.7'
            ]);
            
            if (!$response['success']) {
                echo json_encode([
                    'success' => false,
                    'error' => 'Failed to connect to Google'
                ]);
                break;
            }
            
            // Ekstrak parameter dari halaman
            $params = extractGoogleParameters($response['body']);
            
            // Simpan ke session
            $_SESSION['recovery_session']['data']['identifier'] = $identifier;
            $_SESSION['recovery_session']['data']['params'] = $params['parameters'];
            $_SESSION['recovery_session']['data']['cookies'] = $response['cookies'];
            
            // Submit identifier ke Google
            $postData = [
                'identifier' => $identifier,
                'flowName' => 'GlifWebSignIn',
                'hl' => 'id',
                'flowEntry' => 'ServiceLogin'
            ];
            
            // Tambahkan input hidden
            foreach ($params['hidden_inputs'] as $key => $value) {
                $postData[$key] = $value;
            }
            
            $submitResponse = makeGoogleRequest(
                'https://accounts.google.com/v3/signin/recoveryidentifier',
                'POST',
                $postData,
                [
                    'Content-Type: application/x-www-form-urlencoded',
                    'Origin: https://accounts.google.com',
                    'Referer: https://accounts.google.com/v3/signin/recoveryidentifier'
                ],
                $response['cookies']
            );
            
            if (!$submitResponse['success']) {
                echo json_encode([
                    'success' => false,
                    'error' => 'Failed to submit identifier'
                ]);
                break;
            }
            
            // Analisis respons
            $responseParams = extractGoogleParameters($submitResponse['body']);
            
            // Cek apakah berhasil
            $accountExists = $responseParams['has_password_page'] || 
                            (isset($submitResponse['info']['redirect_url']) && 
                             strpos($submitResponse['info']['redirect_url'], 'challenge/pwd') !== false);
            
            // Update session
            $_SESSION['recovery_session']['data']['cookies'] = array_merge(
                $_SESSION['recovery_session']['data']['cookies'],
                $submitResponse['cookies']
            );
            
            $_SESSION['recovery_session']['data']['params'] = array_merge(
                $_SESSION['recovery_session']['data']['params'],
                $responseParams['parameters']
            );
            
            logActivity('account_check_result', [
                'identifier' => substr($identifier, 0, 3) . '...',
                'exists' => $accountExists
            ]);
            
            echo json_encode([
                'success' => true,
                'exists' => $accountExists,
                'params' => $responseParams['parameters'],
                'has_password_page' => $responseParams['has_password_page'],
                'cookies' => array_keys($submitResponse['cookies']),
                'next_step' => $accountExists ? 'password_verification' : 'invalid_account'
            ]);
            break;
            
        case 'verify_password':
            $password = $input['password'] ?? '';
            $email = $_SESSION['recovery_session']['data']['identifier'] ?? '';
            
            if (empty($email) || empty($password)) {
                echo json_encode([
                    'success' => false,
                    'error' => 'Missing credentials'
                ]);
                break;
            }
            
            logActivity('password_verification', [
                'identifier' => substr($email, 0, 3) . '...'
            ]);
            
            // Build URL dengan parameter yang disimpan
            $params = $_SESSION['recovery_session']['data']['params'] ?? [];
            $urlParams = http_build_query(array_merge([
                'TL' => $params['TL'] ?? '',
                'dsh' => $params['dsh'] ?? '',
                'cid' => '2',
                'flowEntry' => 'ServiceLogin',
                'flowName' => 'GlifWebSignIn',
                'hl' => 'id',
                'checkConnection' => 'youtube:596',
                'checkedDomains' => 'youtube',
                'pstMsg' => '1'
            ], $params));
            
            $passwordUrl = "https://accounts.google.com/v3/signin/challenge/pwd?$urlParams";
            
            // Ambil halaman password terlebih dahulu
            $pageResponse = makeGoogleRequest(
                $passwordUrl,
                'GET',
                null,
                [
                    'Accept: text/html,application/xhtml+xml,application/xml;q=0.9,image/webp,*/*;q=0.8',
                    'Referer: https://accounts.google.com/v3/signin/recoveryidentifier'
                ],
                $_SESSION['recovery_session']['data']['cookies'] ?? []
            );
            
            if (!$pageResponse['success']) {
                echo json_encode([
                    'success' => false,
                    'error' => 'Failed to load password page'
                ]);
                break;
            }
            
            // Ekstrak parameter dari halaman password
            $pageParams = extractGoogleParameters($pageResponse['body']);
            
            // Update cookies
            $_SESSION['recovery_session']['data']['cookies'] = array_merge(
                $_SESSION['recovery_session']['data']['cookies'],
                $pageResponse['cookies']
            );
            
            // Submit password
            $postData = [
                'password' => $password,
                'flowName' => 'GlifWebSignIn',
                'hl' => 'id',
                'flowEntry' => 'ServiceLogin'
            ];
            
            // Tambahkan input hidden dari halaman
            foreach ($pageParams['hidden_inputs'] as $key => $value) {
                $postData[$key] = $value;
            }
            
            $submitResponse = makeGoogleRequest(
                $passwordUrl,
                'POST',
                $postData,
                [
                    'Content-Type: application/x-www-form-urlencoded',
                    'Origin: https://accounts.google.com',
                    'Referer: $passwordUrl'
                ],
                $_SESSION['recovery_session']['data']['cookies']
            );
            
            if (!$submitResponse['success']) {
                echo json_encode([
                    'success' => false,
                    'error' => 'Failed to submit password'
                ]);
                break;
            }
            
            // Update cookies
            $_SESSION['recovery_session']['data']['cookies'] = array_merge(
                $_SESSION['recovery_session']['data']['cookies'],
                $submitResponse['cookies']
            );
            
            // Analisis respons
            $responseParams = extractGoogleParameters($submitResponse['body']);
            
            // Cek redirect location
            $redirectUrl = $submitResponse['info']['redirect_url'] ?? '';
            $requiresDevice = strpos($redirectUrl, 'challenge/dp') !== false || 
                              $responseParams['has_device_page'];
            
            // Simpan ifkv jika ada
            if (isset($responseParams['parameters']['ifkv'])) {
                $_SESSION['recovery_session']['data']['params']['ifkv'] = $responseParams['parameters']['ifkv'];
            }
            
            // Update parameter
            $_SESSION['recovery_session']['data']['params'] = array_merge(
                $_SESSION['recovery_session']['data']['params'],
                $responseParams['parameters']
            );
            
            $passwordValid = $requiresDevice || $responseParams['has_device_page'];
            
            logActivity('password_verification_result', [
                'identifier' => substr($email, 0, 3) . '...',
                'valid' => $passwordValid,
                'requires_device' => $requiresDevice
            ]);
            
            echo json_encode([
                'success' => true,
                'valid' => $passwordValid,
                'requires_device' => $requiresDevice,
                'params' => $responseParams['parameters'],
                'redirect_url' => $redirectUrl,
                'next_step' => $requiresDevice ? 'device_verification' : 'recovery_complete'
            ]);
            break;
            
        case 'verify_device':
            $deviceName = $input['device_name'] ?? '';
            $email = $_SESSION['recovery_session']['data']['identifier'] ?? '';
            
            if (empty($email) || empty($deviceName)) {
                echo json_encode([
                    'success' => false,
                    'error' => 'Missing device information'
                ]);
                break;
            }
            
            logActivity('device_verification', [
                'identifier' => substr($email, 0, 3) . '...',
                'device_name' => $deviceName
            ]);
            
            // Build URL dengan parameter yang disimpan
            $params = $_SESSION['recovery_session']['data']['params'] ?? [];
            $urlParams = http_build_query(array_merge([
                'TL' => $params['TL'] ?? '',
                'dsh' => $params['dsh'] ?? '',
                'cid' => '4',
                'flowEntry' => 'ServiceLogin',
                'flowName' => 'GlifWebSignIn',
                'hl' => 'id',
                'checkConnection' => 'youtube:200',
                'checkedDomains' => 'youtube',
                'pstMsg' => '1',
                'ifkv' => $params['ifkv'] ?? ''
            ], $params));
            
            $deviceUrl = "https://accounts.google.com/v3/signin/challenge/dp?$urlParams";
            
            // Ambil halaman device terlebih dahulu
            $pageResponse = makeGoogleRequest(
                $deviceUrl,
                'GET',
                null,
                [
                    'Accept: text/html,application/xhtml+xml,application/xml;q=0.9,image/webp,*/*;q=0.8',
                    'Referer: ' . ($_SERVER['HTTP_REFERER'] ?? 'https://accounts.google.com/')
                ],
                $_SESSION['recovery_session']['data']['cookies'] ?? []
            );
            
            if (!$pageResponse['success']) {
                echo json_encode([
                    'success' => false,
                    'error' => 'Failed to load device page'
                ]);
                break;
            }
            
            // Ekstrak parameter dari halaman device
            $pageParams = extractGoogleParameters($pageResponse['body']);
            
            // Update cookies
            $_SESSION['recovery_session']['data']['cookies'] = array_merge(
                $_SESSION['recovery_session']['data']['cookies'],
                $pageResponse['cookies']
            );
            
            // Submit device name
            $postData = [
                'deviceName' => $deviceName
            ];
            
            // Tambahkan input hidden dari halaman
            foreach ($pageParams['hidden_inputs'] as $key => $value) {
                $postData[$key] = $value;
            }
            
            $submitResponse = makeGoogleRequest(
                $deviceUrl,
                'POST',
                $postData,
                [
                    'Content-Type: application/x-www-form-urlencoded',
                    'Origin: https://accounts.google.com',
                    'Referer: $deviceUrl'
                ],
                $_SESSION['recovery_session']['data']['cookies']
            );
            
            if (!$submitResponse['success']) {
                echo json_encode([
                    'success' => false,
                    'error' => 'Failed to submit device information'
                ]);
                break;
            }
            
            // Update cookies
            $_SESSION['recovery_session']['data']['cookies'] = array_merge(
                $_SESSION['recovery_session']['data']['cookies'],
                $submitResponse['cookies']
            );
            
            // Analisis respons
            $responseParams = extractGoogleParameters($submitResponse['body']);
            
            // Cek redirect location
            $redirectUrl = $submitResponse['info']['redirect_url'] ?? '';
            $recoveryComplete = strpos($redirectUrl, 'changepassword') !== false || 
                                strpos($submitResponse['body'], 'changepassword') !== false;
            
            logActivity('device_verification_result', [
                'identifier' => substr($email, 0, 3) . '...',
                'device_verified' => $recoveryComplete
            ]);
            
            echo json_encode([
                'success' => true,
                'verified' => $recoveryComplete,
                'params' => $responseParams['parameters'],
                'redirect_url' => $redirectUrl,
                'next_step' => $recoveryComplete ? 'recovery_complete' : 'device_not_recognized'
            ]);
            break;
            
        case 'complete_recovery':
            $email = $_SESSION['recovery_session']['data']['identifier'] ?? '';
            
            if (empty($email)) {
                echo json_encode([
                    'success' => false,
                    'error' => 'No recovery session found'
                ]);
                break;
            }
            
            // Generate temporary password
            $tempPassword = generateStrongPassword();
            
            // Log successful recovery
            logActivity('recovery_complete', [
                'identifier' => substr($email, 0, 3) . '...',
                'timestamp' => date('Y-m-d H:i:s'),
                'ip' => $_SERVER['REMOTE_ADDR']
            ]);
            
            // Clear sensitive data from session
            unset($_SESSION['recovery_session']['data']['identifier']);
            unset($_SESSION['recovery_session']['data']['cookies']);
            unset($_SESSION['recovery_session']['data']['params']);
            
            // Generate new CSRF token
            $_SESSION['csrf_token'] = generateToken();
            
            echo json_encode([
                'success' => true,
                'temp_password' => $tempPassword,
                'email' => $email,
                'timestamp' => date('Y-m-d H:i:s'),
                'csrf_token' => $_SESSION['csrf_token']
            ]);
            break;
            
        case 'get_session_status':
            echo json_encode([
                'success' => true,
                'session_active' => isset($_SESSION['recovery_session']),
                'csrf_token' => $_SESSION['csrf_token']
            ]);
            break;
            
        default:
            echo json_encode([
                'success' => false,
                'error' => 'Invalid action'
            ]);
            break;
    }
} else {
    echo json_encode([
        'success' => false,
        'error' => 'Method not allowed'
    ]);
}
?>