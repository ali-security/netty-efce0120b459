# Surefire only prints a per-class skip count. List every skipped test with its reason and, when
# JUnit only says "assumption is not true/false", the assume*() condition from the test source.
import glob
import re
import xml.etree.ElementTree as ET

GENERIC = re.compile(r'^(Assumption failed: )?assumption is not (true|false)$|^$')
SKIP_CAUSE = re.compile(r'SkipTestException: ([^\r\n]+)')
JETTY_WHY = ('the Jetty ALPN/NPN boot-classpath agent exists only for JDK 8 before 8u252, so'
             ' JettyAlpnSslEngine/JettyNpnSslEngine.isAvailable() is false on this JDK and the JDK provider'
             ' has no NPN; the JDK-native ALPN variants of the same tests run')

# Why each environment-dependent assumption is false on the leg that reports it (from the netty sources).
WHY = [
    ('DirectBufferNoCleaner',
     'PlatformDependent.useDirectBufferNoCleaner() needs the private DirectByteBuffer(long,int) constructor made'
     ' accessible; PlatformDependent0 only tries that when io.netty.tryReflectionSetAccessible is true, which'
     ' defaults to false on Java 9+ (javaVersion() < 9), so these NoCleaner buffer variants only run on Java 8;'
     ' the Cleaner-backed direct buffer variants of the same suite run'),
    ('unsupported address type',
     'the test sends from a plain java.net.DatagramSocket, which only accepts InetSocketAddress; in the epoll'
     ' Unix-domain-socket variant (DomainSocketAddress) the JDK throws "Unsupported address type", so the'
     ' empty-datagram case is only meaningful for, and runs on, the inet transports'),
    ('javaVersion() >= 21',
     'virtual threads exist only on Java 21+, and this leg runs Java 11'),
    ('supportsChannelIteration()',
     'DefaultEventLoop does not track registered channels, so the channel-iteration case does not apply to it;'
     ' it runs for the NIO/epoll event loops'),
    ('ReflectionUtil.trySetAccessible(',
     'ReflectionUtil.trySetAccessible refuses setAccessible(true) when io.netty.tryReflectionSetAccessible is'
     ' false, its default on Java 9+; the same test runs and passes on the linux-x86_64-java8-codecs leg'),
    ('isSunSslEngineAvailable()',
     'SslMasterKeyHandler needs reflective access to sun.security.ssl.SSLSessionImpl.masterSecret, which Java 9+'
     ' module encapsulation denies, so JDK-provider master-key logging is untestable on Java 11'),
    ('serverSslContextProvider() instanceof OpenSSLProvider',
     'master-key logging is not implemented for a Conscrypt server engine (comment in SSLEngineTest)'),
    ('OpenSsl.SUPPORTED_PROTOCOLS_SET.contains(protocol)',
     'the statically linked BoringSSL (-Pboringssl) does not offer this protocol version (e.g. SSLv2/SSLv3), so the'
     ' OpenSSL engine has nothing to test for it'),
    ('getSupportedCipherSuites()).contains(enabledCipher)',
     'the cipher suite is not compiled into the statically linked BoringSSL used by -Pboringssl'),
    ('cipherSupported',
     'the canary cipher is not offered by this provider/JDK combination, so there is no handshake to test'),
    ('assumeTrue(exception != null)',
     'this engine silently ignores the unsupported TLS_DH_anon_WITH_DES_CBC_SHA cipher instead of throwing'),
    ('OpenSsl.useKeyManagerFactory()',
     'BoringSSL-static uses a KeyManagerFactory, which this PEM-specific path does not exercise'),
    ('OpenSsl.isBoringSSL()',
     'the test targets OpenSSL-only behaviour and this leg runs the statically linked BoringSSL'),
]

sources = {}
for path in glob.glob('**/src/test/java/**/*.java', recursive=True) + \
        glob.glob('testsuite*/src/main/java/**/*.java', recursive=True):
    sources.setdefault(path.rsplit('/', 1)[-1][:-5], path)

cache = {}


def read(name):
    if name not in cache:
        path = sources.get(name)
        cache[name] = open(path, encoding='utf-8', errors='replace').read() if path else None
    return cache[name]


def assumes(text):
    return [line.strip().rstrip(';') for line in text.splitlines() if 'assume' in line and '(' in line
            and not re.match(r'\s*(import|public|private|protected|static|void)\b', line)]


def method_bodies(text, method):
    bodies = []
    for match in re.finditer(r'\bvoid\s+' + re.escape(method) + r'\s*\(', text):
        start = text.find('{', match.end())
        if start < 0:
            continue
        depth = 0
        for i in range(start, len(text)):
            if text[i] == '{':
                depth += 1
            elif text[i] == '}':
                depth -= 1
                if depth == 0:
                    bodies.append(text[start:i + 1])
                    break
    return bodies


def explain(classname, method):
    chain = []
    simple = classname.rsplit('.', 1)[-1].split('$')[0]
    while simple and simple not in [c for c, _ in chain]:
        text = read(simple)
        if text is None:
            break
        chain.append((simple, text))
        parent = re.search(r'\bclass\s+' + re.escape(simple) + r'\b[^{]*?\bextends\s+([A-Za-z0-9_]+)', text)
        simple = parent.group(1) if parent else None
    if method:
        for simple, text in chain:
            found = [a for body in method_bodies(text, method) for a in assumes(body)]
            if found:
                return '%s.%s: %s' % (simple, method, '; '.join(dict.fromkeys(found)))
    for simple, text in chain:
        found = assumes(text)
        if found:
            return '%s (class-level): %s' % (simple, '; '.join(list(dict.fromkeys(found))[:4]))
    return None


FRAME = re.compile(r'at io\.netty\.[\w.$]+\((\w+)\.java:(\d+)\)')


def failed_line(trace):
    for simple, line in FRAME.findall(trace or ''):
        text = read(simple)
        if text is not None:
            lines = text.splitlines()
            if int(line) <= len(lines):
                return '%s.java:%s: %s' % (simple, line, lines[int(line) - 1].strip().rstrip(';'))
    return None


reports = glob.glob('**/target/surefire-reports/TEST-*.xml', recursive=True)
reports += glob.glob('**/target/failsafe-reports/TEST-*.xml', recursive=True)
run = failed = errored = skipped = 0
groups = {}
whys = {}
for report in sorted(reports):
    for case in ET.parse(report).getroot().iter('testcase'):
        run += 1
        if case.find('failure') is not None:
            failed += 1
        if case.find('error') is not None:
            errored += 1
        skip = case.find('skipped')
        if skip is None:
            continue
        skipped += 1
        reason = ' '.join((skip.get('message') or '').split())
        classname, name = case.get('classname') or '', case.get('name') or ''
        if GENERIC.match(reason):
            at = failed_line(skip.text)
            if at:
                reason = '%s [failed assumption at %s]' % (reason or 'no message', at)
            else:
                method = re.split(r'[{\[(]', name, 1)[0]
                source = explain(classname, None if method == classname else method)
                if source:
                    reason = '%s [failed assumption in %s]' % (reason or 'no message', source)
        elif reason.startswith('assumption was not met'):
            at = failed_line(skip.text)
            if at:
                reason = '%s [failed assumption at %s]' % (reason, at)
        cause = SKIP_CAUSE.search(skip.text or '')
        if cause:
            reason = '%s [cause: SkipTestException: %s]' % (reason or 'no message', cause.group(1).strip())
        why = None
        for needle, text in WHY:
            if needle in reason:
                why = text
                break
        if why is None and ('Jetty' in reason or (cause and ('NPN' in cause.group(1) or 'ALPN' in cause.group(1)))):
            why = JETTY_WHY
        tag = ''
        if why:
            whys.setdefault(why, len(whys) + 1)
            tag = ' [why #%d]' % whys[why]
        print('SKIPPED %s.%s -- %s%s' % (classname, name, reason or 'no reason given', tag))
        short = re.sub(r'(\[failed assumption (?:at|in) \w+)[^:]*', r'\1', reason or 'no reason given') + tag
        groups.setdefault(short, {}).setdefault(classname.rsplit('.', 1)[-1], 0)
        groups[short][classname.rsplit('.', 1)[-1]] += 1
print('Total skipped tests: %d' % skipped)
# The per-test list above is long; repeat it grouped by reason so every skip reason is visible at once.
print('Skip reasons grouped (count -- reason -- classes):')
for reason, classes in sorted(groups.items(), key=lambda kv: -sum(kv[1].values())):
    print('  %5d -- %s -- %s' % (sum(classes.values()), reason, ', '.join(sorted(classes))))
print('Why each environment-dependent assumption above is false on this leg:')
for why, number in sorted(whys.items(), key=lambda kv: kv[1]):
    print('  why #%d: %s' % (number, why))
specs = []
for pom in glob.glob('testsuite-http2/pom.xml'):
    specs = re.findall(r'<excludeSpec>(.*?)</excludeSpec>', open(pom, encoding='utf-8').read())
if specs and glob.glob('testsuite-http2/target'):
    print('h2spec: any "failed" spec in the h2spec report is one of these %d specs upstream lists in'
          ' testsuite-http2/pom.xml <excludeSpecs> as known non-compliances; h2spec-maven-plugin ignores'
          ' them and fails the build on any other failing spec:' % len(specs))
    for spec in specs:
        print('  excluded h2spec: %s' % spec)
    # h2spec prints no pass/fail line for a test it skips. Name every such leaf section, with the
    # SETTINGS the server advertised (5.1.2 needs SETTINGS_MAX_CONCURRENT_STREAMS to test anything).
    try:
        out = open('build.output', encoding='utf-8', errors='replace').read().splitlines()
    except OSError:
        out = []
    region, inside = [], False
    for line in out:
        if not inside and line.startswith('Hypertext Transfer Protocol Version 2 (HTTP/2)'):
            inside = True
        if inside and (line.startswith('Failures:') or re.match(r'^\d+ tests, \d+ passed, \d+ skipped', line)):
            break
        if inside:
            region.append(re.sub(r'\[(INFO|WARNING|ERROR|DEBUG)\].*', '', line).rstrip())
    items = []
    for line in region:
        h = re.match(r'^( +)(\d+(?:\.\d+)*)\. (.+)$', line)
        if h:
            items.append(('h', len(h.group(1)), h.group(2) + '. ' + h.group(3)))
        elif re.match(r'^ +\S+ \d+: ', line):
            items.append(('r', 0, line.strip()))
    adv = sorted(set(re.findall(r'OUTBOUND SETTINGS: ack=false settings=(\{[^}]*\})', '\n'.join(out))))
    for i, (kind, depth, text) in enumerate(items):
        nxt = items[i + 1] if i + 1 < len(items) else None
        if kind == 'h' and (nxt is None or (nxt[0] == 'h' and nxt[1] <= depth)):
            why = ('h2spec skips it when the server under test does not advertise'
                   ' SETTINGS_MAX_CONCURRENT_STREAMS (there is no limit to exceed)'
                   if text.startswith('5.1.2.') else 'h2spec reported it as skipped')
            print('h2spec skipped test: section "%s" printed no pass/fail line; %s. SETTINGS the netty'
                  ' h2spec server advertised in this run: %s' % (text, why, ', '.join(adv) or 'none found'))
print('Test totals over %d report files: run %d, passed %d, failures %d, errors %d, skipped %d'
      % (len(reports), run, run - failed - errored - skipped, failed, errored, skipped))
