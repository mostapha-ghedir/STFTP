cd /tmp/claude-0/final; rm -rf def ssl asan plain
for t in def ssl asan plain; do cp -a src $t; done
( cd def && sh autogen.sh >/dev/null 2>&1 && ./configure >c.log 2>&1 && make -j2 >m.log 2>&1 ); echo def $?
( cd ssl && sh autogen.sh >/dev/null 2>&1 && ./configure --with-openssl >c.log 2>&1 && make -j2 >m.log 2>&1 ); echo ssl $?
( cd plain && sh autogen.sh >/dev/null 2>&1 && ./configure --disable-stftp >c.log 2>&1 && make -j2 >m.log 2>&1 ); echo plain $?
( cd asan && sh autogen.sh >/dev/null 2>&1 && ./configure CFLAGS="-g -O1 -fsanitize=address,undefined -fno-sanitize-recover=undefined" LDFLAGS="-fsanitize=address,undefined" >c.log 2>&1 && make -j2 >m.log 2>&1 ); echo asan $?
