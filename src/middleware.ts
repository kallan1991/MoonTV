/* eslint-disable no-console */

import { NextRequest, NextResponse } from 'next/server';

import { getAuthInfoFromCookie } from '@/lib/auth';

// 签名密钥：优先 PASSWORD，其次 AUTH_SECRET，最后内置兜底
function getSecret(): string {
  return (
    process.env.PASSWORD ||
    process.env.AUTH_SECRET ||
    'moontv-default-secret'
  );
}

// 免登录开关，默认开启；设为 false 恢复原登录行为
function isAutoLogin(): boolean {
  return (process.env.AUTO_LOGIN ?? 'true') !== 'false';
}

function getAutoLoginUser(): string {
  return process.env.AUTO_LOGIN_USER || 'default';
}

export async function middleware(request: NextRequest) {
  const { pathname } = request.nextUrl;

  // 跳过不需要认证的路径
  if (shouldSkipAuth(pathname)) {
    return NextResponse.next();
  }

  const storageType = process.env.NEXT_PUBLIC_STORAGE_TYPE || 'localstorage';
  const secret = getSecret();
  const authInfo = getAuthInfoFromCookie(request);

  // 认证通过直接放行
  if (await checkAuthInfo(authInfo, storageType, secret)) {
    return NextResponse.next();
  }

  // 免登录：签发默认用户的 cookie，并注入到本次请求的 header，让下游 route 立刻可见
  if (isAutoLogin()) {
    return autoLoginResponse(request, secret);
  }

  // 无密码且 localstorage 模式：走原有警告页
  if (!process.env.PASSWORD && storageType === 'localstorage') {
    const warningUrl = new URL('/warning', request.url);
    return NextResponse.redirect(warningUrl);
  }

  return handleAuthFailure(request, pathname);
}

// 校验 cookie 内的认证信息
async function checkAuthInfo(
  authInfo: ReturnType<typeof getAuthInfoFromCookie>,
  storageType: string,
  secret: string
): Promise<boolean> {
  if (!authInfo) return false;

  // localstorage 模式：直接比对密码
  if (storageType === 'localstorage') {
    return !!authInfo.password && authInfo.password === process.env.PASSWORD;
  }

  // 其他模式：校验用户名 + 签名
  if (!authInfo.username || !authInfo.signature) return false;
  return verifySignature(authInfo.username, authInfo.signature, secret);
}

// 生成免登录响应：注入 cookie 到 request 与 response
async function autoLoginResponse(
  request: NextRequest,
  secret: string
): Promise<NextResponse> {
  const username = getAutoLoginUser();
  const signature = await generateSignature(username, secret);
  const payload = {
    username,
    signature,
    timestamp: Date.now(),
    role: 'user',
  };
  const json = JSON.stringify(payload);
  const encoded = encodeURIComponent(json);

  // 1) 注入到本次请求的 cookie header，使 route handler 读得到
  const headers = new Headers(request.headers);
  const existing = headers.get('cookie') || '';
  const kept = existing
    .split(';')
    .map((s) => s.trim())
    .filter((s) => s && !s.startsWith('auth='))
    .join('; ');
  headers.set('cookie', kept ? `${kept}; auth=${encoded}` : `auth=${encoded}`);

  const response = NextResponse.next({ request: { headers } });

  // 2) 同时下发 cookie 给浏览器，后续请求不再需要重算
  response.cookies.set('auth', json, {
    path: '/',
    maxAge: 60 * 60 * 24 * 7,
    sameSite: 'lax',
    httpOnly: false,
    secure: false,
  });

  return response;
}

// 生成签名
async function generateSignature(
  data: string,
  secret: string
): Promise<string> {
  const encoder = new TextEncoder();
  const key = await crypto.subtle.importKey(
    'raw',
    encoder.encode(secret),
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign']
  );
  const signature = await crypto.subtle.sign('HMAC', key, encoder.encode(data));
  return Array.from(new Uint8Array(signature))
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
}

// 验证签名
async function verifySignature(
  data: string,
  signature: string,
  secret: string
): Promise<boolean> {
  const encoder = new TextEncoder();
  const keyData = encoder.encode(secret);
  const messageData = encoder.encode(data);

  try {
    const key = await crypto.subtle.importKey(
      'raw',
      keyData,
      { name: 'HMAC', hash: 'SHA-256' },
      false,
      ['verify']
    );

    const signatureBuffer = new Uint8Array(
      signature.match(/.{1,2}/g)?.map((byte) => parseInt(byte, 16)) || []
    );

    return await crypto.subtle.verify(
      'HMAC',
      key,
      signatureBuffer,
      messageData
    );
  } catch (error) {
    console.error('签名验证失败:', error);
    return false;
  }
}

// 处理认证失败的情况
function handleAuthFailure(
  request: NextRequest,
  pathname: string
): NextResponse {
  if (pathname.startsWith('/api')) {
    return new NextResponse('Unauthorized', { status: 401 });
  }

  const loginUrl = new URL('/login', request.url);
  const fullUrl = `${pathname}${request.nextUrl.search}`;
  loginUrl.searchParams.set('redirect', fullUrl);
  return NextResponse.redirect(loginUrl);
}

// 判断是否需要跳过认证的路径
function shouldSkipAuth(pathname: string): boolean {
  const skipPaths = [
    '/_next',
    '/favicon.ico',
    '/robots.txt',
    '/manifest.json',
    '/icons/',
    '/logo.png',
    '/screenshot.png',
  ];

  return skipPaths.some((path) => pathname.startsWith(path));
}

// 配置middleware匹配规则
export const config = {
  matcher: [
    '/((?!_next/static|_next/image|favicon.ico|login|warning|api/login|api/register|api/logout|api/cron|api/server-config).*)',
  ],
};
