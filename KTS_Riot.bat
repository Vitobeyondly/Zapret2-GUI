@echo off
chcp 65001 > nul

cd /d "%~dp0"
call service.bat status_zapret
call service.bat check_updates
call service.bat load_game_filter
call service.bat load_user_lists
echo:

set "BIN=%~dp0bin\"
set "LISTS=%~dp0lists\"
set "LUA=%~dp0lua\"
cd /d %BIN%

start "zapret: %~n0" /min "%BIN%winws2.exe" --wf-tcp-out=80,443,2053,2083,2087,2096,2099,5223,8393-8400,8443,%GameFilterTCP% --wf-udp-out=443,5000-5500,7000-8000,19294-19344,50000-50100,%GameFilterUDP% ^
--wf-tcp-empty=1 --ipcache-hostname=1 ^
--blob=zero4:0x00000000 ^
--lua-init=@"%LUA%blobs.lua" ^
--lua-init=@"%LUA%zapret-lib.lua" ^
--lua-init=@"%LUA%zapret-antidpi.lua" ^
--lua-init=@"%LUA%wssize-compensate.lua" ^
--lua-init=@"%LUA%wssize-retry.lua" ^
--filter-tcp=443 --hostlist-domains=googlevideo.com --payload=all --in-range=-s1 ^
--lua-desync=wssize_first_retry --lua-desync=wssize_compensate --in-range=x ^
--lua-desync=wssize:wsize=1:scale=1 --payload=tls_client_hello ^
--lua-desync=fake:blob=zero4:tcp_seq=-10000:tcp_ack=-66000:ip_id=zero:repeats=5 ^
--lua-desync=multidisorder:pos=1,midsld:ip_id=zero --new ^
--filter-tcp=443 --filter-l7=tls --hostlist="%LISTS%list-google.txt" --out-range=-d10 --payload=tls_client_hello ^
--lua-desync=fake:blob=fake_default_tls:tcp_md5:repeats=11:tls_mod=rnd,dupsid,sni=www.google.com ^
--lua-desync=multidisorder:pos=1,midsld --new ^
--filter-udp=443 --filter-l7=quic --hostlist="%LISTS%list-google.txt" --payload=quic_initial ^
--lua-desync=fake:blob=quic_google:repeats=11:ipfrag2 --new ^
--filter-tcp=2053,2083,2087,2096,8443 --filter-l7=tls --hostlist-domains=discord.media --out-range=-d10 --payload=tls_client_hello ^
--lua-desync=fake:blob=fake_default_tls:tcp_md5:repeats=6 ^
--lua-desync=multidisorder:pos=midsld --new ^
--filter-tcp=443,2099,5223,8393-8400 --filter-l7=tls --hostlist-domains=riotgames.com,leagueoflegends.com,pvp.net,riotcdn.net,rdatasrv.net,playvalorant.com,valorant.com --out-range=-d10 --payload=tls_client_hello ^
--lua-desync=fake:blob=fake_default_tls:tcp_md5:repeats=6 ^
--lua-desync=multidisorder:pos=1,midsld --new ^
--filter-udp=5000-5500,7000-8000 --out-range=-n2 --payload=all ^
--lua-desync=fake:blob=ACTIVE_GAME:repeats=10 --new ^
--filter-tcp=443 --filter-l7=tls --hostlist="%LISTS%list-general.txt" --hostlist="%LISTS%list-general-user.txt" --out-range=-d10 --payload=tls_client_hello ^
--lua-desync=fake:blob=fake_default_tls:tcp_md5:repeats=6 ^
--lua-desync=multidisorder:pos=midsld --new ^
--filter-tcp=80 --filter-l7=http --hostlist="%LISTS%list-general.txt" --hostlist="%LISTS%list-general-user.txt" --out-range=-d10 --payload=http_req ^
--lua-desync=fake:blob=fake_default_http:tcp_md5 ^
--lua-desync=fakedsplit:tcp_md5 --new ^
--filter-l7=stun,discord --out-range=-n4 --payload=stun,discord_ip_discovery ^
--lua-desync=fake:blob=ACTIVE_DISCORD:repeats=6 --new ^
--filter-tcp=%GameFilterTCP% --filter-l7=tls --ipset="%LISTS%ipset-all.txt" --out-range=-d10 --payload=tls_client_hello ^
--lua-desync=fake:blob=fake_default_tls:tcp_md5:repeats=6 ^
--lua-desync=multidisorder:pos=1,midsld --new ^
--filter-udp=%GameFilterUDP% --ipset="%LISTS%ipset-all.txt" --out-range=-n2 --payload=all ^
--lua-desync=fake:blob=ACTIVE_GAME:repeats=10
