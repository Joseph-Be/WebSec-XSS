<?php
require '/var/www/lab_private/lib.php';
header('Content-Type: application/json; charset=utf-8');
header('Cache-Control: no-store, no-cache, must-revalidate');
header('Pragma: no-cache');
$out = ['user' => null, 'flags' => []];
try {
    $pdo = lab_db();
    $user = lab_session_username($pdo);
    $out['user'] = $user;
    if ($user === 'alice') {
        $alice = lab_user_guid($pdo, 'alice');
        $samy = lab_user_guid($pdo, 'samy');
        if (!$alice || !$samy) throw new RuntimeException('Lab users not found');
        $flags = lab_flags();
        if (lab_profile_contains($pdo, $samy, ['LAB1_XSS_EXECUTED'])) $out['flags']['task1'] = $flags['task1'];
        // Harmless synthetic marker only. This does not read, validate, or transmit browser cookies.
        // Task 2: profile must reference the listener URL with a cookie expression
        $samy_desc = lab_get_profile_description($pdo, $samy); // use your actual getter
        $t2_ok = $samy_desc !== null
            && preg_match('/<img\s+src\s*=\s*["\']?https?:\/\/[^"\']*:5555\/\?c=/i', $samy_desc)
            && preg_match('/document\.cookie/', $samy_desc);
        if ($t2_ok) $out['flags']['task2'] = $flags['task2'];
        if (lab_is_friend($pdo, $alice, $samy)) $out['flags']['task4'] = $flags['task4'];
        if (lab_profile_contains($pdo, $alice, ['LAB5_PROFILE_UPDATED'])) $out['flags']['task5'] = $flags['task5'];
        if (lab_profile_contains($pdo, $alice, ['<script', 'LAB6_XSS_WORM'])) $out['flags']['task6'] = $flags['task6'];
    }
} catch (Throwable $e) {
    error_log('XSS lab_check error: ' . $e->getMessage());
    $out['error'] = 'lab check unavailable';
}
echo json_encode($out);
