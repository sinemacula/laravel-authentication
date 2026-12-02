<?php

declare(strict_types = 1);

namespace Tests\Fixtures\Http;

use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;
use SineMacula\Laravel\Authentication\Callers\DeclaredCredential;
use Symfony\Component\HttpFoundation\Response;

/**
 * Another package's middleware, ordered after authentication, that answers with
 * the pending action the route declares.
 *
 * @author      Ben Carey <bdmc@sinemacula.co.uk>
 * @copyright   2026 Sine Macula Limited
 *
 * @internal
 */
final class ReadDeclaredAction
{
    /**
     * Answer with the declared action without passing the request on.
     *
     * @param  \Illuminate\Http\Request  $request
     * @param  \Closure(\Illuminate\Http\Request): \Symfony\Component\HttpFoundation\Response  $next
     * @return \Symfony\Component\HttpFoundation\Response
     */
    public function handle(Request $request, \Closure $next): Response
    {
        return new JsonResponse(['action' => DeclaredCredential::of($request)->action?->value]);
    }
}
