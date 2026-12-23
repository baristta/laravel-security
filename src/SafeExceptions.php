<?php

declare(strict_types=1);

namespace Baristta\LaravelSecurity;

use Illuminate\Http\Request;
use Illuminate\Validation\ValidationException;
use Symfony\Component\HttpFoundation\JsonResponse;
use Symfony\Component\HttpFoundation\Response;
use Throwable;

final class SafeExceptions
{
    public static function sanitize(Request $request, Response $response): void
    {
        // Laravel's routing pipeline reports and renders the exception before
        // returning it to outer middleware. Keep intentional API responses intact.
        $exception = $response->exception ?? null;
        if (! $exception instanceof Throwable || $response->getStatusCode() < 400
            || $exception instanceof ValidationException
            || (app()->environment('local') && config('app.debug') === true)) {
            return;
        }

        $status = $response->getStatusCode();
        $message = Response::$statusTexts[$status] ?? match ($status) {
            419 => 'Page Expired',
            default => 'Request failed',
        };
        $json = $response instanceof JsonResponse || $request->expectsJson()
            || str_contains((string) $response->headers->get('Content-Type'), 'json');

        // Preserve authentication challenges, rate limits, CORS and cookies.
        foreach (['Content-Length', 'Content-Encoding', 'Content-Disposition', 'ETag', 'Last-Modified', 'X-Debug-Exception', 'X-Debug-Exception-File'] as $header) {
            $response->headers->remove($header);
        }
        $response->setStatusCode($status, $message);
        $response->headers->set('Cache-Control', 'no-store, private');
        $response->headers->set('Content-Type', $json ? 'application/json' : 'text/html; charset=UTF-8');

        if ($response instanceof JsonResponse) {
            // Rebuild the common API envelope from trusted values only.
            $original = json_decode((string) $response->getContent(), true);
            $envelope = is_array($original) && ! array_diff(['success', 'apiCode', 'message', 'data'], array_keys($original));
            $response->setCallback(null);
            $response->setData($envelope
                ? ['success' => false, 'apiCode' => $status, 'message' => $message, 'data' => []]
                : ['message' => $message]);
        } else {
            $response->setContent($json
                ? json_encode(['message' => $message], JSON_THROW_ON_ERROR)
                : "<!doctype html><html lang=\"en\"><meta charset=\"utf-8\"><title>{$status} {$message}</title><h1>{$status} {$message}</h1></html>");
        }
        if ($request->isMethod('HEAD')) {
            $response->setContent(null);
        }
    }
}
