@echo off
setlocal EnableDelayedExpansion
chcp 65001 >nul 2>nul
title 400 Security Auditors - Lanceur intelligent
cd /d "%~dp0"

:: ===========================================================================
::  400 Security Auditors - run.bat
::  Lanceur intelligent : verifie l'environnement, installe les dependances
::  seulement si necessaire, detecte les ports occupes et bascule
::  automatiquement sur un port libre, puis demarre l'API + le frontend.
::
::  Options :
::    run.bat                 demarrage normal (mode dev)
::    run.bat --prod          build de production + preview
::    run.bat --clean         reinstalle les dependances de zero
::    run.bat --skip-install  ne touche pas aux dependances
::    run.bat --no-open       n'ouvre pas le navigateur
::    run.bat --port 4000     port de depart du frontend
::    run.bat --api-port 5000 port de depart de l'API
:: ===========================================================================

set "WEB_PORT_START=3000"
set "API_PORT_START=3001"
set "MODE=dev"
set "DO_CLEAN=0"
set "SKIP_INSTALL=0"
set "OPEN_BROWSER=1"
set "EXIT_CODE=0"

:: ---------------------------------------------------------------------------
:: 0. Lecture des arguments
:: ---------------------------------------------------------------------------
:parse_args
if "%~1"=="" goto args_done
if /i "%~1"=="--prod"         ( set "MODE=prod"      & shift & goto parse_args )
if /i "%~1"=="--clean"        ( set "DO_CLEAN=1"     & shift & goto parse_args )
if /i "%~1"=="--skip-install" ( set "SKIP_INSTALL=1" & shift & goto parse_args )
if /i "%~1"=="--no-open"      ( set "OPEN_BROWSER=0" & shift & goto parse_args )
if /i "%~1"=="--port"         ( set "WEB_PORT_START=%~2" & shift & shift & goto parse_args )
if /i "%~1"=="--api-port"     ( set "API_PORT_START=%~2" & shift & shift & goto parse_args )
if /i "%~1"=="--help"         goto show_help
if /i "%~1"=="-h"             goto show_help
echo [!] Option inconnue ignoree : %~1
shift
goto parse_args
:args_done

call :banner

:: ---------------------------------------------------------------------------
:: 1. Verification de l'environnement (Node.js / npm)
:: ---------------------------------------------------------------------------
echo [1/5] Verification de l'environnement...

where node >nul 2>nul
if errorlevel 1 (
  echo    [X] Node.js est introuvable dans le PATH.
  echo        Installez Node.js 18 ou superieur : https://nodejs.org/
  set "EXIT_CODE=1"
  goto fin
)

where npm >nul 2>nul
if errorlevel 1 (
  echo    [X] npm est introuvable dans le PATH ^(reinstallez Node.js^).
  set "EXIT_CODE=1"
  goto fin
)

for /f "delims=" %%v in ('node -v 2^>nul') do set "NODE_VER=%%v"
set "NODE_NUM=!NODE_VER:v=!"
for /f "tokens=1 delims=." %%a in ("!NODE_NUM!") do set "NODE_MAJOR=%%a"
if !NODE_MAJOR! LSS 18 (
  echo    [X] Node.js !NODE_VER! detecte. La version 18+ est requise.
  set "EXIT_CODE=1"
  goto fin
)
echo    [OK] Node.js !NODE_VER!

if not exist "package.json" (
  echo    [X] package.json introuvable. Lancez run.bat depuis la racine du projet.
  set "EXIT_CODE=1"
  goto fin
)
echo    [OK] Projet detecte dans "%CD%"

:: ---------------------------------------------------------------------------
:: 2. Configuration (.env.local + cle API Gemini)
:: ---------------------------------------------------------------------------
echo.
echo [2/5] Verification de la configuration...

if not exist ".env.local" (
  if exist ".env.example" (
    copy /y ".env.example" ".env.local" >nul
    echo    [!] .env.local cree depuis .env.example.
    echo        Renseignez GEMINI_API_KEY pour activer l'analyse IA.
  ) else (
    echo GEMINI_API_KEY=> ".env.local"
    echo    [!] .env.local cree ^(vide^). Renseignez GEMINI_API_KEY.
  )
) else (
  findstr /r /c:"^GEMINI_API_KEY=..*" ".env.local" >nul 2>nul
  if errorlevel 1 (
    echo    [!] GEMINI_API_KEY absente ou vide dans .env.local.
    echo        L'application demarre quand meme ^(moteur de regles deterministe seul^).
  ) else (
    findstr /r /c:"^GEMINI_API_KEY=votre_cle_api_gemini" ".env.local" >nul 2>nul
    if errorlevel 1 (
      echo    [OK] Cle API Gemini configuree
    ) else (
      echo    [!] GEMINI_API_KEY contient encore la valeur d'exemple.
    )
  )
)

:: ---------------------------------------------------------------------------
:: 3. Dependances : installation intelligente
:: ---------------------------------------------------------------------------
echo.
echo [3/5] Verification des dependances...

if "!DO_CLEAN!"=="1" (
  if exist "node_modules" (
    echo    [~] Nettoyage de node_modules...
    rmdir /s /q "node_modules"
  )
)

set "NEED_INSTALL=0"
set "INSTALL_REASON="

if not exist "node_modules" (
  set "NEED_INSTALL=1"
  set "INSTALL_REASON=node_modules absent"
) else if not exist "node_modules\.package-lock.json" (
  set "NEED_INSTALL=1"
  set "INSTALL_REASON=installation incomplete"
) else (
  rem -- Le lockfile est-il plus recent que la derniere installation ?
  if exist "package-lock.json" (
    for /f %%s in ('powershell -NoProfile -Command "try{ if((Get-Item 'package-lock.json').LastWriteTime -gt (Get-Item 'node_modules\.package-lock.json').LastWriteTime){'1'}else{'0'} }catch{'0'}" 2^>nul') do set "STALE=%%s"
    if "!STALE!"=="1" (
      set "NEED_INSTALL=1"
      set "INSTALL_REASON=package-lock.json modifie"
    )
  )
  rem -- Verification ciblee des paquets critiques
  if "!NEED_INSTALL!"=="0" (
    for %%p in (vite react react-dom express dotenv concurrently express-rate-limit typescript tailwindcss) do (
      if not exist "node_modules\%%p" (
        set "NEED_INSTALL=1"
        set "INSTALL_REASON=paquet manquant : %%p"
      )
    )
    if not exist "node_modules\@google\genai" (
      set "NEED_INSTALL=1"
      set "INSTALL_REASON=paquet manquant : @google/genai"
    )
    if not exist "node_modules\@vitejs\plugin-react" (
      set "NEED_INSTALL=1"
      set "INSTALL_REASON=paquet manquant : @vitejs/plugin-react"
    )
    if not exist "node_modules\@tailwindcss\vite" (
      set "NEED_INSTALL=1"
      set "INSTALL_REASON=paquet manquant : @tailwindcss/vite"
    )
  )
)

if "!SKIP_INSTALL!"=="1" (
  echo    [~] Installation ignoree ^(--skip-install^).
  set "NEED_INSTALL=0"
)

if "!NEED_INSTALL!"=="1" (
  echo    [~] Installation necessaire : !INSTALL_REASON!
  if exist "package-lock.json" (
    echo    [~] npm ci en cours... ^(cela peut prendre une minute^)
    call npm ci
    if errorlevel 1 (
      echo    [!] npm ci a echoue, tentative avec npm install...
      call npm install
      if errorlevel 1 (
        echo    [X] L'installation des dependances a echoue.
        set "EXIT_CODE=1"
        goto fin
      )
    )
  ) else (
    echo    [~] npm install en cours...
    call npm install
    if errorlevel 1 (
      echo    [X] L'installation des dependances a echoue.
      set "EXIT_CODE=1"
      goto fin
    )
  )
  echo    [OK] Dependances installees
) else (
  echo    [OK] Dependances a jour, rien a installer
)

:: ---------------------------------------------------------------------------
:: 4. Detection des ports libres (bascule automatique)
:: ---------------------------------------------------------------------------
echo.
echo [4/5] Detection des ports...

call :find_free_port !API_PORT_START! API_PORT
if errorlevel 1 (
  echo    [X] Aucun port libre trouve pour l'API a partir de !API_PORT_START!.
  set "EXIT_CODE=1"
  goto fin
)
if not "!API_PORT!"=="!API_PORT_START!" (
  echo    [!] Port !API_PORT_START! occupe -^> bascule de l'API sur !API_PORT!
) else (
  echo    [OK] API      : port !API_PORT!
)

set "AVOID_PORT=!API_PORT!"
call :find_free_port !WEB_PORT_START! WEB_PORT
if errorlevel 1 (
  echo    [X] Aucun port libre trouve pour le frontend a partir de !WEB_PORT_START!.
  set "EXIT_CODE=1"
  goto fin
)
if not "!WEB_PORT!"=="!WEB_PORT_START!" (
  echo    [!] Port !WEB_PORT_START! occupe -^> bascule du frontend sur !WEB_PORT!
) else (
  echo    [OK] Frontend : port !WEB_PORT!
)

set "VITE_PORT=!WEB_PORT!"
set "PORT=!API_PORT!"
set "APP_URL=http://127.0.0.1:!WEB_PORT!"

:: ---------------------------------------------------------------------------
:: 5. Demarrage de l'application
:: ---------------------------------------------------------------------------
echo.
echo [5/5] Demarrage de l'application...

start "400 Auditors - API (port !API_PORT!)" cmd /c "title 400 Auditors - API ^(port !API_PORT!^) && npm run server"

echo    [~] Attente du backend sur le port !API_PORT!...
set /a _wait=0
:wait_api
set /a _wait+=1
call :is_port_used !API_PORT!
if "!PORT_USED!"=="1" goto api_ready
if !_wait! GEQ 30 (
  echo    [!] Le backend n'a pas repondu a temps. Consultez la fenetre "400 Auditors - API".
  goto api_ready
)
ping -n 2 127.0.0.1 >nul 2>nul
goto wait_api
:api_ready
if "!PORT_USED!"=="1" echo    [OK] Backend operationnel : http://127.0.0.1:!API_PORT!

if "!MODE!"=="prod" (
  echo    [~] Build de production...
  call npm run build
  if errorlevel 1 (
    echo    [X] Le build a echoue.
    set "EXIT_CODE=1"
    goto fin
  )
)

if "!OPEN_BROWSER!"=="1" (
  start "" "!APP_URL!"
)

echo.
echo ===========================================================
echo   Application    : !APP_URL!
echo   API d'analyse  : http://127.0.0.1:!API_PORT!
echo   Mode           : !MODE!
echo   Ctrl+C pour arreter le frontend ^(fermez la fenetre API^)
echo ===========================================================
echo.

if "!MODE!"=="prod" (
  call npm run preview -- --port !WEB_PORT!
) else (
  call npm run dev -- --port !WEB_PORT!
)

goto fin

:: ===========================================================================
:: Sous-routines
:: ===========================================================================

:: is_port_used <port> -> PORT_USED=0|1
:is_port_used
set "PORT_USED=0"
for /f "tokens=*" %%L in ('netstat -ano -p TCP 2^>nul ^| findstr /i "LISTENING" ^| findstr /c:":%~1 "') do set "PORT_USED=1"
exit /b 0

:: find_free_port <port_de_depart> <nom_variable_sortie>
:find_free_port
set /a _p=%~1
set "_out=%~2"
set /a _n=0
:fp_loop
if !_p! GTR 65535 exit /b 1
if defined AVOID_PORT if "!_p!"=="!AVOID_PORT!" (
  set /a _p+=1
  set /a _n+=1
  goto fp_loop
)
call :is_port_used !_p!
if "!PORT_USED!"=="0" (
  set "%_out%=!_p!"
  exit /b 0
)
set /a _p+=1
set /a _n+=1
if !_n! GEQ 50 exit /b 1
goto fp_loop

:banner
echo ===========================================================
echo    400 SECURITY AUDITORS - Lanceur intelligent
echo ===========================================================
echo.
exit /b 0

:show_help
call :banner
echo Utilisation : run.bat [options]
echo.
echo   --prod            Build de production puis preview
echo   --clean           Supprime node_modules et reinstalle tout
echo   --skip-install    Ne verifie/installe pas les dependances
echo   --no-open         N'ouvre pas le navigateur automatiquement
echo   --port ^<n^>        Port de depart du frontend ^(defaut 3000^)
echo   --api-port ^<n^>    Port de depart de l'API ^(defaut 3001^)
echo   --help            Affiche cette aide
echo.
exit /b 0

:fin
if not "!EXIT_CODE!"=="0" (
  echo.
  echo [X] Demarrage interrompu.
  echo.
  pause
)
endlocal & exit /b %EXIT_CODE%
