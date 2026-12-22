// Level data. Problems, reachability and scores are real results from `kyuu demo` on the 3-host lab:
// before 55 points / 14 problems, Jenkins upgraded 55 / 13, Redis closed 67 / 12, three old accounts removed 67 / 9.
export const COMPANY = [
  { score: 55, problems: 14, decoys: 0, news: '前任运维昨天走了，什么都没交代。' },
  { score: 55, problems: 13, decoys: 0, news: '最危险的漏洞修好了，可还有一扇门没锁。' },
  { score: 67, problems: 12, decoys: 0, news: '官网照常营业，攻击者进不来了。' },
  { score: 67, problems: 9, decoys: 0, news: '旧钥匙都收了。他没死心，还在附近转。' },
  { score: 67, problems: 9, decoys: 3, news: '假密码摆好了，就等他来拿。' },
  { score: 67, problems: 9, decoys: 3, news: '人抓到了，密码也换了。' },
];

// learn: the one thing the level teaches. use: where to apply it in KYUU. hook: what goes wrong next.
export const LEVELS = [
  {
    n: 1, name: '体检', icon: 'pulse', goal: '攻击者来之前，修好最要命的那个', fixes: ['cdd284b2'],
    title: '他没进来', learn: '先修外面碰得到、黑客正在用的。', use: '打开「告警」，从第一条修起。',
    hook: '他没走远，正在挨家敲门。', next: '去关门', stat: 'problems',
  },
  {
    n: 2, name: '关门', icon: 'door', goal: '关上不该对外开的门', fixes: ['6c6ffcf2'],
    title: '门关好了', learn: '只有客人要用的门，才对外开。', use: '打开「资产」，数一数你开了几扇门。',
    hook: '有把钥匙 98 天没人用，还能开门。', next: '去收钥匙', stat: 'score',
  },
  {
    n: 3, name: '收钥匙', icon: 'key', goal: '收回没人认领的登录钥匙', fixes: ['bcff90f1', '2d77a1f2', '0f8d0090'],
    title: '旧钥匙都收了', learn: '人走了，钥匙不会自己失效。', use: '打开「告警」，找没人认领的钥匙。',
    hook: '他还会再来。给他留点东西。', next: '去放诱饵', stat: 'problems',
  },
  {
    n: 4, name: '放诱饵', icon: 'file', goal: '把假密码放在他会翻的地方',
    title: '他上钩了', learn: '假密码放在没人碰的地方，谁用谁就是坏人。', use: '运行 <code>kyuu trap plan</code>，看它建议放哪。',
    hook: '警报响了，他就在里面。', next: '去抓人', stat: 'decoys',
  },
  {
    n: 5, name: '抓人', icon: 'thief', goal: '有人用了假密码，抓住他',
    title: '抓到了', learn: '先拦住他，再换密码，日志别删。', use: '启动控制台时加 <code>--dashboard-interactive</code>，再到「防护」选拦截方式。',
  },
];

// out: reachable from the internet. used: listed as exploited in the wild.
const OUT_KEY = '他碰得到，但得先有钥匙。还有更急的。';
const INSIDE = '他在街上碰不到这个。先修他碰得到的。';
export const PROBLEMS = [
  { id: 'bcff90f1', host: 'host-01', icon: 'key', t: 'deploy_old 的登录钥匙没人认领', out: true, no: OUT_KEY },
  { id: '5677d96d', host: 'host-01', icon: 'door', t: '远程登录对全网开放', out: true, no: OUT_KEY },
  { id: '2d77a1f2', host: 'host-01', icon: 'person', t: 'dev_temp 不用密码就能当管理员', no: INSIDE },
  { id: 'cdd284b2', host: 'host-02', icon: 'wrench', t: 'Jenkins 发布工具有漏洞', out: true, used: true },
  { id: '6c6ffcf2', host: 'host-02', icon: 'db', t: '谁都能连上 Redis 数据库', out: true, no: '这个也急，下一关就修。但有个漏洞，他现在就在用。' },
  { id: '0d73c569', host: 'host-02', icon: 'db', t: 'PostgreSQL 数据库有漏洞', no: INSIDE },
  { id: '0f8d0090', host: 'host-02', icon: 'person', t: '旧账号 backup_test 还能登录', no: INSIDE },
  { id: '68321e2b', host: 'host-02', icon: 'code', t: 'curl 下载工具有漏洞', no: '它装着，但没在运行。可以等。' },
  { id: '3f1b65b5', host: 'host-03', icon: 'box', t: '2 个容器能控制整台服务器', no: INSIDE },
  { id: '402a7427', host: 'host-03', icon: 'file', t: '数据库密码直接写在配置文件里', no: INSIDE },
  { id: '0cb0aa52', host: 'host-03', icon: 'key', t: '.env 文件里的密钥永不过期', no: INSIDE },
  { id: 'ced2a411', host: 'host-03', icon: 'code', t: 'golang.org/x/net 组件有漏洞', no: INSIDE },
  { id: '688de761', host: 'host-03', icon: 'code', t: 'semver 组件有漏洞', no: INSIDE },
  { id: '76211c78', host: 'host-03', icon: 'code', t: 'axios 组件有漏洞', no: INSIDE },
];
// Each house has one street door per port open to the internet.
export const HOSTS = { 'host-01': 1, 'host-02': 3, 'host-03': 2 };

export const DOORS = [
  { id: 'web', port: 80, name: '官网', icon: 'web', who: '客人用', knock: '公司官网，本来就给客人看。没什么可偷的。' },
  { id: 'redis', port: 6379, name: 'Redis', icon: 'db', who: '官网自己用', knock: '没有密码，直接进来了！里面的数据随便看，随便删。' },
  { id: 'jenkins', port: 8080, name: 'Jenkins', icon: 'wrench', who: '员工用', knock: '员工发布程序的工具。没人拦着，可以慢慢试密码。' },
];
export const UPSTAIRS = [
  { name: '远程登录', icon: 'key' },
  { name: 'Grafana', icon: 'pulse' },
  { name: 'PostgreSQL', icon: 'db' },
];

// Level 3. Accounts on the lab hosts: owner comes from the key comment, last use from the login history.
export const KEYS = [
  { id: 'alice', host: 'host-01', owner: '管理员', last: '今天', can: '管理整台服务器', keep: true, who: 'staff', yes: '管理员本人，请进。', no: 'alice 就是管理员。收了这把，你自己也进不去。' },
  { id: 'deploy_old', host: 'host-01', owner: '前外包的笔记本', last: '98 天前', can: '控制整台服务器', who: 'bad', yes: '外包早走了，钥匙落到了他手里。', no: '外包早走了，98 天没用的钥匙还能控制整台服务器。' },
  { id: 'kyuu-ro', host: 'host-01', owner: 'KYUU 体检用', last: '5 分钟前', can: '只能看，不能改', keep: true, who: 'kyuu', yes: 'KYUU 每次体检都用它，只看不改。', no: '这把是 KYUU 的。收了它，体检就停了。' },
  { id: 'dev_temp', host: 'host-01', owner: '没人认领', last: '没有记录', can: '不用密码就能当管理员', who: 'bad', yes: '又是他。临时账号用完没删，谁都能捡。', no: '临时账号，没人认领，还能当管理员。' },
  { id: 'backup_test', host: 'host-02', owner: '没人认领', last: '没有记录', can: '普通登录', who: 'bad', yes: '还是他。', no: '没人认领，也没人用过，留着只会被人捡走。' },
];

// Level 4. The lure rooms are the three places `kyuu demo` recommends for decoys.
export const ROOMS = [
  { id: 'alice', icon: 'person', name: 'alice 的文件夹', path: '/home/alice', no: 'alice 天天翻自己的文件夹，会误用假密码。' },
  { id: 'old', icon: 'folder', name: '前外包的文件夹', path: '/home/deploy_old', lure: true },
  { id: 'site', icon: 'web', name: '官网首页', path: '/', no: '客人天天看首页，警报会响个没完。' },
  { id: 'ops', icon: 'db', name: '真密码旁边', path: 'compose.yml', lure: true },
  { id: 'fonts', icon: 'font', name: '字体文件夹', path: '/usr/share/fonts', no: '他只找密码，不会去翻字体。' },
  { id: 'env', icon: 'lock', name: '没公开的网址', path: '/.env', lure: true },
];

// Level 5. Documentation-only addresses; the bad one is the simulated intruder in `kyuu demo`.
export const CROWD = [
  { ip: '198.51.100.44', bad: true },
  { ip: '198.51.100.41' },
  { ip: '203.0.113.44' },
  { ip: '198.51.100.14' },
];
// {h}: every server he reached.
export const RESPONSE = {
  first: {
    title: '警报！host-01 的<br>假密码被人用了。', sub: '他正往隔壁走。先做什么？',
    options: [
      { id: 'isolate', icon: 'lock', t: '隔离 {h}', ok: true },
      { id: 'rotate', icon: 'key', t: '马上换密码', no: '他还在里面，新密码他也看得到。' },
      { id: 'reboot', icon: 'power', t: '关机重启', no: '一重启，他留下的痕迹就没了。' },
    ],
  },
  last: {
    title: '封住了。<br>可他翻过 {h}。', sub: '接下来做什么？',
    options: [
      { id: 'change', icon: 'key', t: '换掉 {h} 的密码', ok: true },
      { id: 'wipe', icon: 'bin', t: '删掉日志', no: '日志没了，就查不出他动过什么。' },
      { id: 'strike', icon: 'thief', t: '黑回他那台电脑', no: '那台多半也是被他占的，反击还违法。' },
    ],
  },
};
