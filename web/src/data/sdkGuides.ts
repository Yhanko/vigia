export interface SDKPlatformGuide {
  id: string;
  label: string;
  installCmd: string;
  snippet: (dsn: string) => string;
}

export const SDK_GUIDES: SDKPlatformGuide[] = [
  {
    id: "node",
    label: "Node.js",
    installCmd: "pnpm add @sentry/node",
    snippet: (dsn) => `import * as Sentry from "@sentry/node";

Sentry.init({
  dsn: "${dsn}",
  environment: process.env.NODE_ENV ?? "production",
  release: "api@1.0.0",
});

Sentry.captureException(new Error("Teste de ligação Vigia"));`,
  },
  {
    id: "javascript",
    label: "Browser / React",
    installCmd: "pnpm add @sentry/react",
    snippet: (dsn) => `import * as Sentry from "@sentry/react";

Sentry.init({
  dsn: "${dsn}",
  environment: "production",
  release: "web@1.0.0",
});`,
  },
  {
    id: "python",
    label: "Python / Django",
    installCmd: "pip install sentry-sdk",
    snippet: (dsn) => `import sentry_sdk

sentry_sdk.init(
    dsn="${dsn}",
    environment="production",
    release="backend@1.0.0",
)

sentry_sdk.capture_message("Teste de ligação Vigia")`,
  },
  {
    id: "php",
    label: "PHP / Laravel",
    installCmd: "composer require sentry/sentry-laravel",
    snippet: (dsn) => `// .env
SENTRY_LARAVEL_DSN="${dsn}"
SENTRY_ENVIRONMENT=production

// Teste rápido
\\Sentry\\captureMessage('Teste de ligação Vigia');`,
  },
  {
    id: "java",
    label: "Java / Spring Boot",
    installCmd: "// Maven: io.sentry:sentry-spring-boot-starter-jakarta",
    snippet: (dsn) => `# application.properties
sentry.dsn=${dsn}
sentry.environment=production
sentry.release=service@1.0.0`,
  },
  {
    id: "csharp",
    label: ".NET / ASP.NET Core",
    installCmd: "dotnet add package Sentry.AspNetCore",
    snippet: (dsn) => `builder.WebHost.UseSentry(o => {
    o.Dsn = "${dsn}";
    o.Environment = "production";
    o.Release = "api@1.0.0";
});`,
  },
  {
    id: "go",
    label: "Go",
    installCmd: "go get github.com/getsentry/sentry-go",
    snippet: (dsn) => `import "github.com/getsentry/sentry-go"

_ = sentry.Init(sentry.ClientOptions{
    Dsn:         "${dsn}",
    Environment: "production",
    Release:     "worker@1.0.0",
})
defer sentry.Flush(2 * time.Second)
sentry.CaptureMessage("Teste de ligação Vigia")`,
  },
  {
    id: "mobile",
    label: "React Native / Flutter",
    installCmd:
      "pnpm add @sentry/react-native  # ou: flutter pub add sentry_flutter",
    snippet: (dsn) => `// React Native
import * as Sentry from "@sentry/react-native";
Sentry.init({ dsn: "${dsn}", environment: "production" });

// Flutter
await SentryFlutter.init((o) {
  o.dsn = "${dsn}";
  o.environment = "production";
});`,
  },
];
