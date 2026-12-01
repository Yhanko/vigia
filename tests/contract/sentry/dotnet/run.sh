set -eu
export DOTNET_CLI_TELEMETRY_OPTOUT=1 DOTNET_NOLOGO=1 DOTNET_SKIP_FIRST_TIME_EXPERIENCE=1
mkdir -p /app && cd /app
dotnet new console --force -o . >/dev/null
cp /sdk/Program.cs Program.cs
dotnet add package Sentry --version "${SDK_VERSION}" >/dev/null
dotnet run -c Release
