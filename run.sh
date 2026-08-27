#!/usr/bin/env bash

set -euo pipefail

# Validate input argument
if [ $# -ne 1 ] || { [ "$1" != "login" ] && [ "$1" != "register" ] && [ "$1" != "recover" ]; }; then
    echo -e "\e[31mUsage: ./run.sh <login|register|recover>\e[0m"
    exit 1
fi

ROOT_PATH=$(pwd)
LOG_FILE="$ROOT_PATH/server.log"

# Activate virtual environment
source "$ROOT_PATH/env/bin/activate"

# 1. Cleanup function to stop background server on script exit or interrupt
cleanup() {
    if [ -n "${SERVER_PID:-}" ]; then
        kill "$SERVER_PID" 2>/dev/null || true
    fi
}
trap cleanup EXIT INT TERM

# 2. Check if port 8000 is already in use and start server in background
if (echo > /dev/tcp/127.0.0.1/8000) 2>/dev/null || nc -z 127.0.0.1 8000 2>/dev/null; then
    echo -e "\e[33mServer is already running on port 8000.\e[0m"
else
    echo -e "\e[34mStarting server in background...\e[0m"
    (cd Server && uvicorn app.main:app --host 127.0.0.1 --port 8000 --reload > "$LOG_FILE" 2>&1) &
    SERVER_PID=$!

    # 3. Wait until port 8000 is open and actively accepting connections
    echo -ne "\e[33mWaiting for server initialization...\e[0m"
    while ! (echo > /dev/tcp/127.0.0.1/8000) 2>/dev/null && ! nc -z 127.0.0.1 8000 2>/dev/null; do
        sleep 0.2
    done
    echo -e " \e[32m[Ready]\e[0m\n"
fi

# 4. Run CLI with clean terminal input
python -m Client.main "$1"