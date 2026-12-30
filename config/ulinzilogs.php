<?php

return [
    // From your UlinziLogs dashboard. Nothing is reported while this is empty.
    'api_key' => env('ULINZI_API_KEY'),

    // The name shown in the dashboard. Your app name is used when this is empty.
    'app_name' => env('ULINZI_APP_NAME'),

    // Only for testing against your own copy of UlinziLogs.
    'ingest_url' => env('ULINZI_INGEST_URL'),

    // Addresses of your load balancer or CDN, separated by commas. Leave it empty
    // if the proxy is on the same machine or private network.
    'trusted_proxies' => env('ULINZI_TRUSTED_PROXIES'),

    // Longest wait for UlinziLogs, in seconds. Only matters with blocking on.
    'timeout' => env('ULINZI_TIMEOUT', 2),

    // The version that is running, such as 1.4.2. Many hosts set the commit for you.
    'release' => env('ULINZI_RELEASE'),

    // Send the line of code that broke and three on either side. Text in quotes is hidden on lines that handle secrets.
    'send_source' => env('ULINZI_SEND_SOURCE', true),

    // Send the last log lines before an error, with emails, long numbers and secrets hidden.
    'send_logs' => env('ULINZI_SEND_LOGS', true),

    // Also explain errors in your terminal. Follows APP_DEBUG when empty.
    'explain' => env('ULINZI_EXPLAIN'),
];
