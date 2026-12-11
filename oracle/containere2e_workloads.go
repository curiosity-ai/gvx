package main

// Workloads of the container harness (golden step containere2e). Each one
// is a shell script that runs inside a pinned image and prints only what is
// deterministic: counts, digests, verdicts, and versions that the image
// pins. docs/port/container-validation.md lists what each one exercises.

// ctBusyboxScript drives the shell and the core utilities of busybox.
const ctBusyboxScript = `set -e
echo "uname: $(uname -s -m)"
busybox | head -1 | cut -d' ' -f1-2
cd /tmp
mkdir -p a/b/c
echo hello > a/b/c/f
cp -r a d
mv d e
ln -s ../f e/b/l
ls -R e
find /tmp/a /tmp/e | sort
seq 1 1000 | awk '{s+=$1} END {print "awk sum", s}'
printf '%s\n' c b a | sort | tr a-z A-Z | xargs echo
echo abc | sed s/b/X/
grep -c root /etc/passwd
dd if=/dev/zero of=/tmp/z bs=1M count=8 2>/dev/null
md5sum /tmp/z
wc -c < /tmp/z
tar czf /tmp/t.tgz -C /tmp a
tar tzf /tmp/t.tgz | sort
gzip -t /tmp/t.tgz && echo gzip-ok
sha256sum /bin/busybox | cut -c1-16
(sleep 0.1; echo background) &
wait
trap 'echo trapped USR1' USR1
kill -USR1 $$
grep -E '^(Name|State|Threads|NoNewPrivs):' /proc/self/status
echo "id: $(id -u):$(id -g) hostname: $(hostname)"
date -u -d @0 '+%Y-%m-%d %H:%M:%S'
echo $((7 * 6)) $((1 << 40))
sh -c 'exit 7' || echo "sh exit $?"
echo done
`

// ctAlpineScript drives musl: the dynamic loader run as a static-PIE
// program, ldd, the package database, and getent.
const ctAlpineScript = `set -e
echo "alpine $(cat /etc/alpine-release)"
/lib/ld-musl-x86_64.so.1 2>&1 | head -2 || true
/lib/ld-musl-x86_64.so.1 /bin/busybox echo run through the loader
ldd /bin/busybox
apk --version
echo "packages: $(apk info | wc -l)"
apk info -v 2>/dev/null | sort | sha256sum | cut -c1-16
apk audit --system 2>&1 | sort
getent passwd root
getent group wheel
getent hosts localhost | sort
echo "hello" | iconv -f utf-8 -t utf-16le | od -An -tx1 | head -1
cd /tmp && for i in $(seq 50); do echo "line $i" >> f; done && sha1sum f
echo done
`

// ctDebianScript drives glibc, bash, coreutils, /etc lookups, dpkg, and
// reads of /proc and /sys.
const ctDebianScript = `set -eu
echo "bash ${BASH_VERSINFO[0]}.${BASH_VERSINFO[1]} debian $(cat /etc/debian_version)"
arr=(c a b)
printf '%s\n' "${arr[@]}" | sort | paste -sd,
declare -A m=([x]=1 [y]=2)
echo "assoc ${#m[@]} ${m[y]}"
diff <(seq 5) <(seq 5 | sort -n) && echo process-substitution-ok
coproc UP { tr a-z A-Z; }
echo hello >&"${UP[1]}"
exec {UP[1]}>&-
read -r line <&"${UP[0]}"
echo "coproc $line"
wait
mkdir /tmp/d && cd /tmp/d
seq 100000 > nums
sha256sum nums
split -l 30000 nums part.
ls
cat part.* | cmp - nums && echo split-ok
sort -nr nums | head -3 | paste -sd' '
printf 'b 2\na 1\nc 3\n' | sort > k1
printf 'a x\nb y\nd z\n' > k2
join k1 k2
comm -12 <(cut -d' ' -f1 k1) <(cut -d' ' -f1 k2) | paste -sd,
factor 1234567
numfmt --to=iec 1048576
date -u -d @86400 '+%F %T'
base64 nums | sha256sum | cut -c1-16
stat -c '%s %a %F' nums
truncate -s 10M sparse
du --apparent-size -k sparse
touch -d @1000000000 f
stat -c '%Y %h' f
ln f hl
ln -s f sl
stat -c '%h' f
readlink sl
realpath sl
getent passwd root
getent group root
getent hosts localhost | sort
id nobody
whoami
grep -E '^(Name|State|Threads|Uid|Gid|NoNewPrivs|Seccomp):' /proc/self/status
cat /proc/sys/kernel/ostype
awk '{print $2, $3}' /proc/self/stat
grep -E '^(Max open files|Max processes)' /proc/self/limits | awk '{print $1, $2, $3, $4}'
awk '{print $2, $3}' /proc/mounts | sort
readlink /proc/self/exe
ls /proc/self/fd | wc -l
ls /sys | paste -sd' '
ls /sys/class/net 2>&1 | paste -sd' '
echo "dpkg packages: $(dpkg -l | grep -c '^ii')"
dpkg --verify | awk '{print $1}' | sort | uniq -c | tr -s ' '
echo "usr files: $(find /usr -xdev -type f | wc -l) links: $(find /usr -xdev -type l | wc -l)"
tar -C /usr/share -cf - --sort=name --owner=0 --group=0 --numeric-owner common-licenses | sha256sum | cut -c1-16
echo "ulimit $(ulimit -n) umask $(umask)"
echo done
`

// ctPythonScript drives CPython: threads, multiprocessing, subprocess,
// sqlite3, hashlib over a large file, epoll and select, mmap, and a
// loopback TCP and UDP server with clients.
const ctPythonScript = `set -e
cd /tmp
cat > /tmp/w.py <<'EOF'
import hashlib, mmap, multiprocessing as mp, os, select, socket, sqlite3, subprocess, sys, threading

def sq(x):
    return x * x

def put(q, i):
    q.put(i * 3)

def main():
    print("python", sys.version.split()[0], sys.platform)
    lock = threading.Lock()
    total = [0]
    def work(i):
        h = hashlib.sha256()
        for j in range(2000):
            h.update(("%d:%d" % (i, j)).encode())
        with lock:
            total[0] += int(h.hexdigest()[:8], 16)
    ts = [threading.Thread(target=work, args=(i,)) for i in range(16)]
    for t in ts:
        t.start()
    for t in ts:
        t.join()
    print("threads total", total[0])
    for method in ("fork", "spawn"):
        ctx = mp.get_context(method)
        with ctx.Pool(4) as p:
            print("pool", method, sum(p.map(sq, range(1000))))
    q = mp.Queue()
    ps = [mp.Process(target=put, args=(q, i)) for i in range(8)]
    for p in ps:
        p.start()
    got = sorted(q.get() for _ in ps)
    for p in ps:
        p.join()
    print("processes", got, [p.exitcode for p in ps])
    r = subprocess.run(["sh", "-c", "echo from-sh; echo err >&2; exit 3"], capture_output=True, text=True)
    print("subprocess", r.returncode, r.stdout.strip(), r.stderr.strip())
    db = sqlite3.connect("/tmp/t.db")
    c = db.cursor()
    print("journal", c.execute("pragma journal_mode=wal").fetchone()[0])
    c.execute("create table t(k integer primary key, v text)")
    c.executemany("insert into t(v) values(?)", [("v%d" % i,) for i in range(20000)])
    db.commit()
    c.execute("create index iv on t(v)")
    print("sqlite", c.execute("select count(*), sum(k), max(v) from t").fetchone())
    c.execute("pragma wal_checkpoint(truncate)")
    db.close()
    db = sqlite3.connect("/tmp/t.db")
    print("sqlite reopen", db.execute("select count(*) from t where v like 'v1%'").fetchone()[0])
    db.close()
    block = hashlib.sha512(b"seed").digest() * 2048
    with open("/tmp/big", "wb") as f:
        for i in range(512):
            f.write(block[i % 7:] + block[:i % 7])
        f.flush()
        os.fsync(f.fileno())
    h = hashlib.sha256()
    with open("/tmp/big", "rb") as f:
        while True:
            b = f.read(1 << 20)
            if not b:
                break
            h.update(b)
    print("big", os.path.getsize("/tmp/big"), h.hexdigest()[:16])
    r, w = os.pipe()
    ep = select.epoll()
    ep.register(r, select.EPOLLIN)
    print("epoll empty", ep.poll(0.05))
    os.write(w, b"x")
    print("epoll ready", [(fd == r, ev) for fd, ev in ep.poll(1)])
    a, b = socket.socketpair()
    b.send(b"ping")
    rl, _, _ = select.select([a], [], [], 1)
    print("select", rl == [a], a.recv(4))
    with open("/tmp/m", "w+b") as f:
        f.truncate(1 << 20)
        m = mmap.mmap(f.fileno(), 1 << 20)
        m[100:105] = b"hello"
        m.flush()
        m.close()
    with open("/tmp/m", "rb") as f:
        f.seek(100)
        print("mmap file", f.read(5))
    m = mmap.mmap(-1, 4096)
    pid = os.fork()
    if pid == 0:
        m[0:5] = b"child"
        os._exit(0)
    os.waitpid(pid, 0)
    print("mmap shared", m[0:5])
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen()
    def serve():
        conn, _ = srv.accept()
        data = b""
        while len(data) < (1 << 20):
            chunk = conn.recv(65536)
            if not chunk:
                break
            data += chunk
        conn.sendall(hashlib.sha256(data).hexdigest().encode())
        conn.close()
    th = threading.Thread(target=serve)
    th.start()
    cl = socket.create_connection(srv.getsockname())
    payload = bytes(range(256)) * 4096
    cl.sendall(payload)
    print("tcp", cl.recv(64).decode() == hashlib.sha256(payload).hexdigest())
    cl.close()
    th.join()
    u1 = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    u1.bind(("127.0.0.1", 0))
    u2 = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    u2.sendto(b"datagram", u1.getsockname())
    print("udp", u1.recvfrom(64)[0])
    print("done")

if __name__ == "__main__":
    main()
EOF
python3 /tmp/w.py
`

// ctNodeScript drives node: the V8 JIT, worker threads, fs promises,
// crypto, and an http server and client on loopback.
const ctNodeScript = `set -e
cat > /tmp/w.js <<'EOF'
const { Worker, isMainThread, parentPort, workerData } = require('worker_threads');
const fs = require('fs/promises');
const http = require('http');
const crypto = require('crypto');
if (!isMainThread) {
  let x = 0;
  for (let i = 0; i < 5e6; i++) x = (x * 31 + i) % 1000003;
  parentPort.postMessage(x + workerData);
  return;
}
function fib(n) { return n < 2 ? n : fib(n - 1) + fib(n - 2); }
function get(port, path, method, body) {
  return new Promise((resolve, reject) => {
    const req = http.request({ host: '127.0.0.1', port, path, method: method || 'GET' }, (res) => {
      const chunks = [];
      res.on('data', (c) => chunks.push(c));
      res.on('end', () => resolve({ status: res.statusCode, body: Buffer.concat(chunks) }));
    });
    req.on('error', reject);
    req.end(body);
  });
}
(async () => {
  console.log('node', process.version, process.arch);
  console.log('fib', fib(27));
  const results = await Promise.all([0, 1, 2, 3].map((i) => new Promise((res, rej) => {
    const w = new Worker(__filename, { workerData: i });
    w.on('message', res);
    w.on('error', rej);
  })));
  console.log('workers', results.join(','));
  await fs.mkdir('/tmp/n/a/b', { recursive: true });
  for (let i = 0; i < 100; i++) await fs.writeFile('/tmp/n/a/b/f' + i, 'x'.repeat(i));
  const names = (await fs.readdir('/tmp/n/a/b')).sort();
  let size = 0;
  for (const n of names) size += (await fs.stat('/tmp/n/a/b/' + n)).size;
  console.log('fs', names.length, size);
  await fs.rename('/tmp/n/a/b/f1', '/tmp/n/moved');
  await fs.unlink('/tmp/n/moved');
  await fs.rm('/tmp/n', { recursive: true });
  console.log('fs removed', await fs.access('/tmp/n').then(() => false, () => true));
  const big = Buffer.alloc(8 << 20);
  for (let i = 0; i < big.length; i++) big[i] = (i * 7) & 255;
  console.log('sha256', crypto.createHash('sha256').update(big).digest('hex').slice(0, 16));
  const srv = http.createServer((req, res) => {
    if (req.url === '/big') { res.end(Buffer.alloc(1 << 20, 'a')); return; }
    if (req.method === 'POST') { const c = []; req.on('data', (d) => c.push(d)); req.on('end', () => res.end(Buffer.concat(c).toString().toUpperCase())); return; }
    res.writeHead(404); res.end('nope');
  });
  await new Promise((r) => srv.listen(0, '127.0.0.1', r));
  const port = srv.address().port;
  const b = await get(port, '/big');
  console.log('http big', b.status, b.body.length, crypto.createHash('sha256').update(b.body).digest('hex').slice(0, 16));
  const m = await get(port, '/missing');
  console.log('http missing', m.status, m.body.toString());
  const p = await get(port, '/echo', 'POST', 'hello post');
  console.log('http post', p.status, p.body.toString());
  const many = await Promise.all(Array.from({ length: 20 }, () => get(port, '/big')));
  console.log('http parallel', many.every((r) => r.status === 200 && r.body.length === (1 << 20)));
  srv.close();
  console.log('done');
})();
EOF
node /tmp/w.js
`

// ctGoScript builds and runs a Go program with goroutines, timers,
// signals, and os/exec, with the image's toolchain.
const ctGoScript = `set -e
export GOCACHE=/tmp/gocache GOFLAGS=-mod=mod CGO_ENABLED=0 HOME=/tmp
mkdir -p /tmp/app && cd /tmp/app
cat > go.mod <<'EOF'
module app

go 1.23
EOF
cat > main.go <<'EOF'
package main

import (
	"crypto/sha256"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"strconv"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

func main() {
	if len(os.Args) > 1 && os.Args[1] == "child" {
		fmt.Println("child env", os.Getenv("X"))
		os.Exit(5)
	}
	var wg sync.WaitGroup
	var sum atomic.Int64
	for i := 0; i < 64; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			h := sha256.Sum256([]byte(strconv.Itoa(i)))
			for j := 0; j < 20000; j++ {
				h = sha256.Sum256(h[:])
			}
			sum.Add(int64(h[0]))
		}(i)
	}
	wg.Wait()
	fmt.Println("goroutines", sum.Load())
	ch := make(chan int)
	out := make(chan int)
	go func() {
		t := 0
		for v := range ch {
			t += v
		}
		out <- t
	}()
	for i := 0; i < 100000; i++ {
		ch <- i
	}
	close(ch)
	fmt.Println("channel", <-out)
	t0 := time.Now()
	<-time.NewTimer(50 * time.Millisecond).C
	fmt.Println("timer waited 50ms:", time.Since(t0) >= 50*time.Millisecond)
	tk := time.NewTicker(10 * time.Millisecond)
	for i := 0; i < 5; i++ {
		<-tk.C
	}
	tk.Stop()
	fmt.Println("ticker 5 ticks:", time.Since(t0) >= 100*time.Millisecond)
	c := make(chan os.Signal, 1)
	signal.Notify(c, syscall.SIGUSR1)
	syscall.Kill(os.Getpid(), syscall.SIGUSR1)
	fmt.Println("signal", <-c)
	cmd := exec.Command(os.Args[0], "child")
	cmd.Env = append(os.Environ(), "X=from-parent")
	o, err := cmd.Output()
	fmt.Printf("exec %q %v\n", o, err)
	o, err = exec.Command("sh", "-c", "echo hi; exit 2").Output()
	fmt.Printf("exec sh %q %v\n", o, err)
	if err := os.WriteFile("/tmp/app/data", []byte("data"), 0o600); err != nil {
		panic(err)
	}
	fi, err := os.Stat("/tmp/app/data")
	fmt.Println("file", fi.Size(), fi.Mode(), err)
}
EOF
go version
go vet ./...
go build -o app .
./app
echo "app exit $?"
`

// ctGccScript compiles C programs with gcc: pthreads, fork and exec, a
// pipe, and shared memory, linked dynamically, statically, and as a static
// PIE.
const ctGccScript = `set -e
mkdir /tmp/c && cd /tmp/c
cat > t.c <<'EOF'
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <unistd.h>
#define N 8
static uint64_t out[N];
static uint64_t total;
static pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
static void *work(void *arg) {
  uintptr_t id = (uintptr_t)arg;
  uint64_t x = id + 1;
  for (int i = 0; i < 2000000; i++) x = x * 6364136223846793005ULL + 1442695040888963407ULL;
  out[id] = x;
  pthread_mutex_lock(&mu);
  total += x >> 40;
  pthread_mutex_unlock(&mu);
  return 0;
}
int main(int argc, char **argv) {
  if (argc > 1) {
    printf("exec'd child %s\n", argv[1]);
    return 9;
  }
  pthread_t t[N];
  for (uintptr_t i = 0; i < N; i++)
    if (pthread_create(&t[i], 0, work, (void *)i)) return 1;
  for (int i = 0; i < N; i++) pthread_join(t[i], 0);
  printf("total %llu last %016llx\n", (unsigned long long)total, (unsigned long long)out[N - 1]);
  int p[2];
  if (pipe(p)) return 2;
  char *shared = mmap(0, 4096, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
  pid_t pid = fork();
  if (pid == 0) {
    strcpy(shared, "written by child");
    write(p[1], "pipe data", 9);
    _exit(4);
  }
  int st;
  waitpid(pid, &st, 0);
  char buf[16] = {0};
  read(p[0], buf, 9);
  printf("fork exit %d pipe %s shared %s\n", WEXITSTATUS(st), buf, shared);
  fflush(stdout);
  pid = fork();
  if (pid == 0) {
    execl(argv[0], argv[0], "arg", (char *)0);
    _exit(127);
  }
  waitpid(pid, &st, 0);
  printf("exec exit %d\n", WEXITSTATUS(st));
  return 0;
}
EOF
gcc --version | head -1
gcc -O2 -pthread -o dyn t.c
gcc -O2 -pthread -static -o static t.c
gcc -O2 -pthread -static-pie -o spie t.c
for b in dyn static spie; do echo "== $b"; ./$b; done
echo done
`

// ctJavaScript runs a Java program from source on HotSpot: the javac in
// the JVM, many threads, and the G1 and serial collectors.
const ctJavaScript = `set -e
cd /tmp
cat > Main.java <<'EOF'
import java.lang.management.ManagementFactory;
import java.security.MessageDigest;
import java.util.*;
import java.util.concurrent.*;
import java.util.concurrent.atomic.AtomicLong;

public class Main {
    public static void main(String[] args) throws Exception {
        ExecutorService pool = Executors.newFixedThreadPool(32);
        List<Future<Long>> fs = new ArrayList<>();
        for (int i = 0; i < 64; i++) {
            final int id = i;
            fs.add(pool.submit(() -> {
                MessageDigest md = MessageDigest.getInstance("SHA-256");
                byte[] h = Integer.toString(id).getBytes();
                for (int j = 0; j < 20000; j++) h = md.digest(h);
                return (long) (h[0] & 0xff);
            }));
        }
        long sum = 0;
        for (Future<Long> f : fs) sum += f.get();
        pool.shutdown();
        pool.awaitTermination(1, TimeUnit.MINUTES);
        System.out.println("threads " + sum);
        ConcurrentHashMap<Integer, Integer> m = new ConcurrentHashMap<>();
        Thread[] ts = new Thread[16];
        for (int t = 0; t < ts.length; t++) {
            final int base = t;
            ts[t] = new Thread(() -> { for (int i = 0; i < 10000; i++) m.merge(i % 1000, base, Integer::sum); });
            ts[t].start();
        }
        for (Thread t : ts) t.join();
        long total = 0;
        for (int v : m.values()) total += v;
        System.out.println("map " + m.size() + " " + total);
        AtomicLong live = new AtomicLong();
        for (int round = 0; round < 20; round++) {
            List<int[]> garbage = new ArrayList<>();
            for (int i = 0; i < 100000; i++) garbage.add(new int[16]);
            live.addAndGet(garbage.size());
        }
        System.gc();
        long gcs = 0;
        for (var gc : ManagementFactory.getGarbageCollectorMXBeans()) gcs += gc.getCollectionCount();
        System.out.println("allocated " + live.get() + " collections " + (gcs > 0));
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < 100000; i++) sb.append(i % 10);
        System.out.println("string " + sb.length() + " " + sb.toString().hashCode());
        long x = 0;
        for (int i = 0; i < 50000000; i++) x += (i ^ (i >>> 3)) & 7;
        System.out.println("jit loop " + x);
    }
}
EOF
java -version 2>&1 | head -1
java -Xmx256m -XX:+UseG1GC Main.java
java -Xmx256m -XX:+UseSerialGC Main.java | tail -1
echo done
`

// ctRedisScript starts redis-server, drives it with redis-cli and
// redis-benchmark on loopback, and saves to disk with BGSAVE (a fork).
const ctRedisScript = `set -e
mkdir -p /tmp/r && cd /tmp/r
redis-server --daemonize yes --dir /tmp/r --bind 127.0.0.1 --port 6379 --save '' --appendonly no --logfile /tmp/r/log --enable-debug-command yes
for i in $(seq 200); do redis-cli ping >/dev/null 2>&1 && break; sleep 0.05; done
redis-cli ping
redis-cli set k v
redis-cli get k
redis-cli incrby n 5
redis-cli rpush l a b c
redis-cli lrange l 0 -1
redis-cli hset h f1 1 f2 2
redis-cli hgetall h
redis-cli debug populate 20000
redis-cli dbsize
redis-benchmark -q -n 2000 -c 4 -t set,get,incr,lpush,lpop --csv | cut -d, -f1
redis-cli bgsave
while [ "$(redis-cli info persistence | tr -d '\r' | grep '^rdb_bgsave_in_progress:')" != "rdb_bgsave_in_progress:0" ]; do sleep 0.05; done
redis-cli info persistence | tr -d '\r' | grep '^rdb_last_bgsave_status:'
redis-check-rdb /tmp/r/dump.rdb | grep -E 'keys read|RDB looks OK' | sed 's/^\[offset [0-9]*\] //'
redis-cli shutdown nosave || true
for i in $(seq 200); do redis-cli ping >/dev/null 2>&1 || break; sleep 0.05; done
echo done
`

// ctPostgresSQL is the SQL of the postgres workload.
const ctPostgresSQL = `select version() like 'PostgreSQL 17.%';
create table t (id serial primary key, v text, n int);
insert into t (v, n) select md5(i::text), i % 97 from generate_series(1, 100000) i;
create index on t (n);
analyze t;
select count(*), sum(n), md5(string_agg(v, '' order by id)) from t;
select n, count(*) from t where n < 3 group by n order by n;
begin;
update t set n = n + 1 where id % 2 = 0;
rollback;
select sum(n) from t;
create table j as select jsonb_build_object('a', i, 'b', repeat('x', i % 10)) d from generate_series(1, 1000) i;
select count(*) from j where (d->>'a')::int % 7 = 0;
set max_parallel_workers_per_gather = 2;
set parallel_setup_cost = 0;
set parallel_tuple_cost = 0;
set min_parallel_table_scan_size = 0;
select count(*) from t where v like 'a%';
checkpoint;
select 'ok';
`

// ctPostgresScript runs initdb, starts the server, runs SQL through psql
// over a Unix socket, and stops the server. It runs as the image's
// postgres user.
const ctPostgresScript = `set -e
export PGDATA=/var/lib/postgresql/data
initdb -D "$PGDATA" -U postgres --auth=trust --no-instructions -E UTF8 --locale=C > /tmp/initdb.log 2>&1 || { cat /tmp/initdb.log; exit 1; }
grep -E '^(selecting|creating|running|performing|syncing|Success)' /tmp/initdb.log
pg_ctl -D "$PGDATA" -o "-c listen_addresses='' -k /tmp" -l /tmp/pg.log -w start > /dev/null
echo started
psql -h /tmp -U postgres -v ON_ERROR_STOP=1 -At -f /tmp/w.sql
pg_ctl -D "$PGDATA" -m fast -w stop > /dev/null
echo stopped
grep -c ERROR /tmp/pg.log || true
`

// ctNginxScript serves static files with nginx (a master and two workers)
// and fetches them with curl over loopback.
const ctNginxScript = `set -e
mkdir -p /tmp/www /tmp/nginx
printf 'hello nginx\n' > /tmp/www/index.html
seq 1 150000 > /tmp/www/big.txt
cat > /tmp/nginx.conf <<'EOF'
worker_processes 2;
pid /tmp/nginx/nginx.pid;
error_log /tmp/nginx/error.log;
events { worker_connections 64; }
http {
  access_log off;
  sendfile on;
  client_body_temp_path /tmp/nginx/body;
  proxy_temp_path /tmp/nginx/proxy;
  fastcgi_temp_path /tmp/nginx/fastcgi;
  uwsgi_temp_path /tmp/nginx/uwsgi;
  scgi_temp_path /tmp/nginx/scgi;
  include /etc/nginx/mime.types;
  server {
    listen 127.0.0.1:8080;
    root /tmp/www;
    location /api { return 200 "api ok\n"; }
  }
}
EOF
nginx -v 2>&1
nginx -t -c /tmp/nginx.conf 2>&1 | sed 's/^nginx: //'
nginx -c /tmp/nginx.conf
for i in $(seq 200); do curl -s -o /dev/null http://127.0.0.1:8080/ && break; sleep 0.05; done
curl -s -o /dev/null -w '%{http_code} %{size_download} %{content_type}\n' http://127.0.0.1:8080/
curl -s http://127.0.0.1:8080/index.html
curl -s http://127.0.0.1:8080/big.txt | sha256sum | cut -c1-16
sha256sum /tmp/www/big.txt | cut -c1-16
curl -s -o /dev/null -w '%{http_code}\n' http://127.0.0.1:8080/missing
curl -s http://127.0.0.1:8080/api
curl -sI http://127.0.0.1:8080/big.txt | tr -d '\r' | grep -E '^(HTTP|Content-Length|Content-Type|Accept-Ranges)'
curl -s -r 100-109 http://127.0.0.1:8080/big.txt | od -An -c | tr -s ' '
seq 20 | xargs -P 8 -I{} curl -s -o /dev/null -w '%{http_code}\n' http://127.0.0.1:8080/big.txt | sort | uniq -c | tr -s ' '
nginx -c /tmp/nginx.conf -s quit 2>&1 | grep -o 'signal process started'
for i in $(seq 200); do [ -e /tmp/nginx/nginx.pid ] || break; sleep 0.05; done
echo "stopped $([ -e /tmp/nginx/nginx.pid ] && echo no || echo yes)"
grep -c emerg /tmp/nginx/error.log || true
`

// ctStressScript stresses the file system and the in-sandbox memory
// cgroup: many small files, rename, link, and unlink, fsync, large
// sequential and random I/O, and a memory hog under memory.max.
const ctStressScript = `set -e
mkdir /work && cd /work
i=0
while [ $i -lt 2000 ]; do echo "file $i" > f$i; i=$((i + 1)); done
echo "files $(ls | wc -l) $(cat f* | md5sum | cut -c1-16)"
for i in $(seq 0 299); do mv f$i g$i; ln g$i h$i; rm g$i; done
echo "after rename $(ls | wc -l) links $(ls h* | wc -l) $(cat h5)"
fsync h1 h2 && sync && echo fsync-ok
seq 1 200000 > blk
for i in $(seq 50); do cat blk; done > big
echo "big $(wc -c < big) $(md5sum big | cut -c1-16)"
dd if=big of=big2 bs=1M conv=fsync 2>/dev/null
cmp big big2 && echo copy-ok
for off in 17 999 12345 40000 77 3000 9999; do dd if=blk of=big bs=4096 seek=$off count=1 conv=notrunc 2>/dev/null; done
echo "random writes $(md5sum big | cut -c1-16)"
echo "random read $(dd if=big bs=4096 skip=12345 count=1 2>/dev/null | md5sum | cut -c1-16)"
truncate -s 1G sparse && echo "sparse $(wc -c < sparse)" && rm sparse
rm big big2 h*
echo "left $(ls | wc -l) files"
cg=/sys/fs/cgroup
echo +memory > $cg/cgroup.subtree_control
mkdir $cg/hog
echo 33554432 > $cg/hog/memory.max
set +e
sh -c 'echo $$ > /sys/fs/cgroup/hog/cgroup.procs; exec awk "BEGIN { s = \"x\"; while (1) s = s s }"'
echo "hog exit $?"
grep oom_kill $cg/hog/memory.events
set -e
echo done
`

// ctPythonCkpScript builds state in CPython (a large dict, threads, an
// sqlite database, and a socket pair with data in flight), waits for a
// restore, and checks the state.
const ctPythonCkpScript = `set -e
cat > /tmp/c.py <<'EOF'
import os, socket, sqlite3, sys, threading, time
d = {i: str(i) * 3 for i in range(200000)}
db = sqlite3.connect("/tmp/c.db")
db.execute("create table t(v)")
db.executemany("insert into t values(?)", [(i,) for i in range(1000)])
db.commit()
a, b = socket.socketpair()
a.send(b"in flight")
stop = threading.Event()
ticks = [0]
def tick():
    while not stop.wait(0.01):
        ticks[0] += 1
th = threading.Thread(target=tick)
th.start()
print("before", flush=True)
gap = time.time() - time.monotonic()
deadline = time.monotonic() + 120
while time.time() - time.monotonic() - gap < 1:
    time.sleep(0.05)
    if time.monotonic() > deadline:
        print("FAIL no restore")
        sys.exit(1)
print("restored")
print("dict", len(d), d[123456])
print("sqlite", db.execute("select count(*), sum(v) from t").fetchone())
print("socket", b.recv(64))
t0 = ticks[0]
time.sleep(0.2)
print("thread alive", th.is_alive(), ticks[0] > t0)
stop.set()
th.join()
EOF
python3 /tmp/c.py
`

// ctRedisCkpScript keeps a redis server with data across a checkpoint.
const ctRedisCkpScript = `set -e
redis-server --daemonize yes --dir /tmp --bind 127.0.0.1 --port 6379 --save '' --appendonly no --logfile /tmp/redis.log --enable-debug-command yes
for i in $(seq 200); do redis-cli ping >/dev/null 2>&1 && break; sleep 0.05; done
redis-cli debug populate 10000 > /dev/null
redis-cli set k before-checkpoint > /dev/null
echo before
/.e2e/sandboxprobe ckp-wait
redis-cli get k
redis-cli dbsize
redis-cli set k2 after > /dev/null
redis-cli get k2
redis-cli shutdown nosave || true
`

// ctCgroupCkpScript keeps a child cgroup of the in-sandbox cgroup2 mount,
// with pids and memory limits and a member process, across a checkpoint.
const ctCgroupCkpScript = `set -e
cg=/sys/fs/cgroup
echo +pids +memory > $cg/cgroup.subtree_control
mkdir $cg/work
echo 64 > $cg/work/pids.max
echo 33554432 > $cg/work/memory.max
sh -c 'echo $$ > /sys/fs/cgroup/work/cgroup.procs; exec sleep 1000' &
kid=$!
for i in $(seq 100); do [ -s $cg/work/cgroup.procs ] && break; sleep 0.05; done
echo before
/.e2e/sandboxprobe ckp-wait
echo "subtree $(cat $cg/cgroup.subtree_control)"
echo "pids.max $(cat $cg/work/pids.max) memory.max $(cat $cg/work/memory.max)"
echo "procs $(wc -l < $cg/work/cgroup.procs) pids.current $(cat $cg/work/pids.current)"
mkdir $cg/work/sub
echo "sub controllers $(cat $cg/work/sub/cgroup.controllers)"
rmdir $cg/work/sub
kill $kid
wait $kid || true
echo "after kill $(wc -l < $cg/work/cgroup.procs)"
rmdir $cg/work
echo done
`

// ctPostgresCkpScript keeps a postgres server with a table across a
// checkpoint.
const ctPostgresCkpScript = `set -e
export PGDATA=/var/lib/postgresql/data
initdb -D "$PGDATA" -U postgres --auth=trust --no-instructions -E UTF8 --locale=C > /tmp/initdb.log 2>&1 || { cat /tmp/initdb.log; exit 1; }
pg_ctl -D "$PGDATA" -o "-c listen_addresses='' -k /tmp" -l /tmp/pg.log -w start > /dev/null
psql -h /tmp -U postgres -v ON_ERROR_STOP=1 -At -c "create table t as select i from generate_series(1, 10000) i" > /dev/null
echo before
/.e2e/sandboxprobe ckp-wait
psql -h /tmp -U postgres -v ON_ERROR_STOP=1 -At -c "insert into t values (0)" -c "select count(*), sum(i) from t"
pg_ctl -D "$PGDATA" -m fast -w stop > /dev/null
echo stopped
`

// ctLimitsScript runs a fork storm under pids.max and a memory hog under
// memory.max in child cgroups of the in-sandbox cgroup2 mount. Python forks,
// because a busybox shell exits when a fork fails.
const ctLimitsScript = `set -e
cg=/sys/fs/cgroup
echo +pids +memory > $cg/cgroup.subtree_control
mkdir $cg/storm $cg/hog
echo 40 > $cg/storm/pids.max
echo 67108864 > $cg/hog/memory.max
cat > /tmp/l.py <<'EOF'
import os

def storm():
    with open("/sys/fs/cgroup/storm/cgroup.procs", "w") as f:
        f.write(str(os.getpid()))
    r, w = os.pipe()
    kids, failed = [], 0
    for _ in range(100):
        try:
            pid = os.fork()
        except BlockingIOError:
            failed += 1
            continue
        if pid == 0:
            os.close(w)
            os.read(r, 1)
            os._exit(0)
        kids.append(pid)
    os.close(w)
    codes = sorted({os.waitpid(p, 0)[1] for p in kids})
    print("storm forked", len(kids), "failed", failed, "statuses", codes, flush=True)

def hog():
    with open("/sys/fs/cgroup/hog/cgroup.procs", "w") as f:
        f.write(str(os.getpid()))
    chunks = []
    for i in range(32):
        chunks.append(bytearray(4 << 20))
        for j in range(0, len(chunks[-1]), 4096):
            chunks[-1][j] = 1
    print("hog 128 MiB survived", flush=True)

pid = os.fork()
if pid == 0:
    storm()
    os._exit(0)
os.waitpid(pid, 0)
print("storm events", open("/sys/fs/cgroup/storm/pids.events").read().strip())
pid = os.fork()
if pid == 0:
    hog()
    os._exit(0)
_, st = os.waitpid(pid, 0)
print("hog signaled", os.WIFSIGNALED(st), "signal", os.WTERMSIG(st) if os.WIFSIGNALED(st) else None)
print("hog events", [l for l in open("/sys/fs/cgroup/hog/memory.events").read().splitlines() if l.startswith("oom_kill")])
EOF
python3 /tmp/l.py
echo done
`
