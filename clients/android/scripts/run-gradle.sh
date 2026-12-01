#!/usr/bin/env bash
set -euo pipefail

# Portable Gradle runner for clients/android:
# - Selects a JDK 21 or JDK 17 installation that provides javac (avoiding Java 25/JRE-only traps)
# - Auto-detects ANDROID_HOME
# - Forwards HTTP_PROXY / HTTPS_PROXY into Gradle JVM system properties when configured

ANDROID_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

pick_jdk() {
    local candidates=()
    if [[ -n "${JAVA_HOME:-}" ]]; then
        candidates+=("$JAVA_HOME")
    fi
    candidates+=(
        "$HOME/Android/jdk-21"
        "/usr/lib/jvm/java-21-openjdk-amd64"
        "/usr/lib/jvm/java-17-openjdk-amd64"
        "/usr/lib/jvm/temurin-21-jdk-amd64"
        "/usr/lib/jvm/temurin-17-jdk-amd64"
    )
    for dir in "${candidates[@]}"; do
        if [[ -x "$dir/bin/javac" ]]; then
            local ver
            ver="$("$dir/bin/java" -version 2>&1 | head -n 1 || true)"
            if [[ "$ver" == *'"17.'* || "$ver" == *'"21.'* ]]; then
                echo "$dir"
                return 0
            fi
        fi
    done
    return 1
}

if SELECTED_JDK="$(pick_jdk)"; then
    export JAVA_HOME="$SELECTED_JDK"
fi

if [[ -z "${ANDROID_HOME:-}" && -d "$HOME/Android/Sdk" ]]; then
    export ANDROID_HOME="$HOME/Android/Sdk"
fi

GRADLE_BIN=""
if [[ -x "$ANDROID_DIR/gradlew" ]]; then
    GRADLE_BIN="$ANDROID_DIR/gradlew"
elif command -v gradle >/dev/null 2>&1; then
    GRADLE_BIN="$(command -v gradle)"
else
    GRADLE_BIN="$(find "$HOME/.gradle/wrapper/dists" -maxdepth 5 -path '*/bin/gradle' -type f 2>/dev/null | sort -V | tail -n 1 || true)"
fi

if [[ -z "$GRADLE_BIN" || ! -x "$GRADLE_BIN" ]]; then
    echo "error: no gradle or gradlew executable found" >&2
    exit 1
fi

PROXY_ARGS=()
parse_proxy_flag() {
    local url="$1"
    local scheme="$2"
    if [[ -n "$url" ]]; then
        local stripped="${url#*://}"
        stripped="${stripped%/}"
        local host="${stripped%%:*}"
        local port="${stripped##*:}"
        if [[ -n "$host" && "$port" =~ ^[0-9]+$ ]]; then
            PROXY_ARGS+=("-D${scheme}.proxyHost=${host}" "-D${scheme}.proxyPort=${port}")
        fi
    fi
}
parse_proxy_flag "${http_proxy:-${HTTP_PROXY:-}}" "http"
parse_proxy_flag "${https_proxy:-${HTTPS_PROXY:-}}" "https"

if (( ${#PROXY_ARGS[@]} > 0 )); then
    export GRADLE_OPTS="${GRADLE_OPTS:-} ${PROXY_ARGS[*]}"
    exec "$GRADLE_BIN" -p "$ANDROID_DIR" --no-daemon "${PROXY_ARGS[@]}" "$@"
else
    exec "$GRADLE_BIN" -p "$ANDROID_DIR" "$@"
fi
