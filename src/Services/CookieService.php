<?php

declare(strict_types=1);

namespace F16inkin\ORB\Auth\Services;

class CookieService
{
    public static function set(string $refreshToken, string $path, string $domain, bool $secure = false, bool $httpOnly = true, string $sameSite = 'Lax') : void {
        setcookie('refresh_token', $refreshToken, [
            'expires'  => time() + 60 * 60 * 24 * 14,  // 14 дней
            /**
             * 'path'     => '/dashboard/main/employees', если при генерации куки оставляю вот эту запись то при редиректе
             * на http://app.pulse.local:8080/dashboard/main эта кука есть! в Cookies
             * 'path'     => '/auth/refresh', если при генерации куки стоит данный путь, т окуки не видно вообще в Cookies
             */
            //'path'     => '/dashboard/main/employees', // cookie уходит только на /dashboard/main/employees
            //'path'     => '/auth/refresh', // cookie уходит только на /auth/refresh
            'path'  =>  $path, //Кука устанавливается и видна должна быть на всех роутах
            'domain'   => $domain,              // доступен на поддоменах
            'secure'   => $secure,                       // только HTTPS
            'httponly' => $httpOnly,                        // JS не видит
            'samesite' => $sameSite,                       // защита от CSRF
        ]);
    }

}