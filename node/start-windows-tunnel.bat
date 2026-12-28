@echo off
chcp 65001 >nul
title API Router (Cloudflare Tunnel)
cd /d "%~dp0"
where node >nul 2>nul
if errorlevel 1 (
  echo [ERROR] Node.js not found. Install Node.js 22.5+ from https://nodejs.org
  pause
  exit /b 1
)
node server.js --tunnel %*
if errorlevel 1 pause
