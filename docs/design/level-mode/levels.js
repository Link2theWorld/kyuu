// Level data. Problems, reachability and scores are real results from `kyuu demo` on the 3-host lab:
// before 55 points / 14 problems, Jenkins upgraded 55 / 13, Redis closed 67 / 12.
export const COMPANY = [
  { score: 55, problems: 14, news: '前任运维昨天走了，什么都没交代。' },
  { score: 55, problems: 13, news: '最危险的漏洞修好了，可还有一扇门没锁。' },
  { score: 67, problems: 12, news: '官网照常营业，攻击者进不来了。' },
];

// learn: the one thing the level teaches. use: where to apply it in KYUU. hook: what goes wrong next.
export const LEVELS = [
  {
    n: 1, name: '体检', icon: 'pulse', goal: '攻击者来之前，修好最要命的那个', built: true,
    title: '他没进来', learn: '先修外面碰得到、黑客正在用的。', use: '打开「告警」，从第一条修起。',
    hook: '他没走远，正在挨家敲门。', next: '去关门', stat: 'problems',
  },
  {
    n: 2, name: '关门', icon: 'door', goal: '关上不该对外开的门', built: true,
    title: '门关好了', learn: '只有客人要用的门，才对外开。', use: '打开「资产」，数一数你开了几扇门。',
    hook: '有把钥匙 98 天没人用，还能开门。', stat: 'score',
  },
  { n: 3, name: '收钥匙', icon: 'key', goal: '收回没人认领的登录钥匙' },
  { n: 4, name: '放诱饵', icon: 'file', goal: '把假密码放在他会翻的地方' },
  { n: 5, name: '抓人', icon: 'thief', goal: '有人碰了诱饵，封掉他' },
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
