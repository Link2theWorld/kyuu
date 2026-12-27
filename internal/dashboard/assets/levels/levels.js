// The five levels: three servers of a small company. Each text is [zh, en, ko, ja].
// Scores, problems and where they can be reached from are results of `kyuu demo`. TestLevelsMatchTheProduct
// runs the audit after every fix of levels 1 to 3 and names the line here that is wrong.

// The company after each level, before the first one on top.
export const COMPANY = [
  { score: 47, problems: 15, decoys: 0, news: ['前任运维昨天走了，什么都没交代。', 'The last admin left yesterday and told you nothing.', '전임 관리자가 어제 떠났습니다. 인수인계는 없었습니다.', '前任の管理者は昨日辞めました。引き継ぎはありません。'] },
  { score: 47, problems: 14, decoys: 0, news: ['最危险的漏洞修好了，可还有一扇门没锁。', 'The most dangerous flaw is fixed, but one door is still unlocked.', '가장 위험한 취약점은 고쳤지만, 잠기지 않은 문이 하나 있습니다.', '一番危ない脆弱性は直しました。でも、鍵のかかっていないドアがあります。'] },
  { score: 67, problems: 12, decoys: 0, news: ['官网照常营业，攻击者进不来了。', 'The website is open as usual, and the attacker can’t get in.', '홈페이지는 평소처럼 열려 있고, 공격자는 들어오지 못합니다.', 'サイトはいつもどおり営業中。攻撃者は入れません。'] },
  { score: 67, problems: 9, decoys: 0, news: ['旧钥匙都收了。他没死心，还在附近转。', 'The old keys are gone. He hasn’t given up and is still around.', '오래된 키는 모두 회수했습니다. 공격자는 아직 주위를 맴돌고 있습니다.', '古い鍵はすべて回収しました。攻撃者はあきらめず、まだ近くにいます。'] },
  { score: 67, problems: 9, decoys: 3, news: ['假密码摆好了，就等他来拿。', 'The fake passwords are in place. Now we wait for him.', '가짜 비밀번호를 놓았습니다. 이제 공격자가 오기를 기다립니다.', '偽パスワードを置きました。あとは取りに来るのを待つだけです。'] },
  { score: 67, problems: 9, decoys: 3, news: ['人抓到了，密码也换了。', 'He is caught, and the passwords are changed.', '공격자를 잡았고, 비밀번호도 바꿨습니다.', '攻撃者を捕まえ、パスワードも変えました。'] },
];

// fixes: the problems a level ends. stat: the number of COMPANY that shows it.
// learn: the one thing the level teaches. use: where to apply it in KYUU, with the names from i18n.js.
// hook: what goes wrong next.
export const LEVELS = [
  {
    n: 1, icon: 'intrusions', stat: 'problems', fixes: ['afab9c92'],
    name: ['体检', 'Checkup', '점검', '点検'],
    goal: ['攻击者来之前，修好最要命的那个', 'Fix the deadliest problem before the attacker gets here', '공격자가 오기 전에 가장 위험한 문제 고치기', '攻撃者が来る前に、一番危ない問題を直す'],
    title: ['他没进来', 'He didn’t get in', '막아냈습니다', '侵入を防ぎました'],
    learn: ['先修外面碰得到、黑客正在用的。', 'First fix what the internet can reach and attackers already use.', '외부에서 닿고 해커가 이미 쓰는 것부터 고칩니다.', '外から届き、攻撃者がすでに使っているものから直します。'],
    use: ['打开「{alerts}」，从第一条修起。', 'Open {alerts} and start at the top.', '“{alerts}”를 열고 맨 위부터 고치세요.', '「{alerts}」を開き、一番上から直します。'],
    hook: ['他没走远，正在挨家敲门。', 'He hasn’t gone far. He is knocking on every door.', '멀리 가지 않고 집집마다 문을 두드리고 있습니다.', 'まだ近くにいます。次々とドアをノックしています。'],
    next: ['去关门', 'Close the doors', '문 닫으러 가기', '戸締まりに行く'],
  },
  {
    n: 2, icon: 'door', stat: 'score', fixes: ['6c6ffcf2', 'ee945636'],
    name: ['关门', 'Close the doors', '문 닫기', '戸締まり'],
    goal: ['关上不该对外开的门', 'Close the doors that should not face the internet', '외부에 열려 있으면 안 되는 문 닫기', '外に開けておく必要のないドアを閉める'],
    title: ['门关好了', 'Doors closed', '문을 닫았습니다', 'ドアを閉めました'],
    learn: ['只有客人要用的门，才对外开。', 'Only the doors that visitors need face the internet.', '손님이 쓰는 문만 외부에 엽니다.', '外に開けるのは、お客さんが使うドアだけです。'],
    use: ['打开「{assets}」，数一数你开了几扇门。', 'Open {assets} and count your open doors.', '“{assets}”을 열고 열린 문이 몇 개인지 세어 보세요.', '「{assets}」を開き、開いているドアを数えます。'],
    hook: ['有把钥匙 98 天没人用，还能开门。', 'One key has been idle for 98 days and still opens the door.', '98일 동안 쓰지 않은 키가 아직 문을 엽니다.', '98 日間使われていない鍵で、まだドアが開きます。'],
    next: ['去收钥匙', 'Collect the keys', '키 회수하러 가기', '鍵を回収しに行く'],
  },
  {
    n: 3, icon: 'key', stat: 'problems', fixes: ['bcff90f1', '2d77a1f2', '0f8d0090'],
    name: ['收钥匙', 'Collect the keys', '키 회수', '鍵の回収'],
    goal: ['收回没人认领的登录钥匙', 'Take back the login keys that nobody owns', '주인 없는 로그인 키 회수하기', '持ち主のいないログイン鍵を回収する'],
    title: ['旧钥匙都收了', 'The old keys are gone', '오래된 키를 모두 회수했습니다', '古い鍵をすべて回収しました'],
    learn: ['人走了，钥匙不会自己失效。', 'People leave, but their keys keep working.', '사람은 떠나도 키는 저절로 무효가 되지 않습니다.', '人が去っても、鍵は勝手に無効になりません。'],
    use: ['打开「{alerts}」，找没人认领的钥匙。', 'Open {alerts} and look for keys that nobody owns.', '“{alerts}”를 열고 주인 없는 키를 찾아보세요.', '「{alerts}」を開き、持ち主のいない鍵を探します。'],
    hook: ['他还会再来。给他留点东西。', 'He will be back. Leave something for him.', '공격자는 다시 옵니다. 선물을 하나 남겨 둡시다.', '攻撃者はまた来ます。何か置いておきましょう。'],
    next: ['去放诱饵', 'Set the decoys', '미끼 놓으러 가기', 'おとりを置きに行く'],
  },
  {
    n: 4, icon: 'file', stat: 'decoys',
    name: ['放诱饵', 'Set the decoys', '미끼 놓기', 'おとりを置く'],
    goal: ['把假密码放在他会翻的地方', 'Put fake passwords where the attacker will look', '공격자가 뒤질 곳에 가짜 비밀번호 놓기', '攻撃者が探す場所に偽パスワードを置く'],
    title: ['他上钩了', 'He took the bait', '미끼를 물었습니다', '攻撃者がかかりました'],
    learn: ['假密码放在没人碰的地方，谁用谁就是坏人。', 'Put fake passwords where nobody goes. Whoever uses one is an intruder.', '가짜 비밀번호는 아무도 건드리지 않는 곳에 둡니다. 쓰는 사람이 침입자입니다.', '偽パスワードは誰も触らない場所に置きます。使った人が侵入者です。'],
    use: ['运行 {trapPlan}，看它建议放哪。', 'Run {trapPlan} to see where KYUU would put them.', '{trapPlan} 명령으로 추천하는 위치를 확인하세요.', '{trapPlan} を実行し、おすすめの置き場所を見ます。'],
    hook: ['警报响了，他就在里面。', 'The alarm is ringing. He is inside.', '경보가 울립니다. 공격자가 안에 있습니다.', '警報が鳴っています。攻撃者は中にいます。'],
    next: ['去抓人', 'Catch him', '잡으러 가기', '捕まえに行く'],
  },
  {
    n: 5, icon: 'thief',
    name: ['抓人', 'Catch him', '공격자 잡기', '捕まえる'],
    goal: ['有人用了假密码，抓住他', 'Someone used a fake password. Catch him', '누군가 가짜 비밀번호를 썼습니다. 잡으세요', '誰かが偽パスワードを使った。捕まえる'],
    title: ['抓到了', 'Got him', '잡았습니다', '捕まえました'],
    learn: ['先拦住他，再换密码，日志别删。', 'Stop him first, then change the passwords. Keep the logs.', '먼저 막고, 그다음 비밀번호를 바꿉니다. 로그는 지우지 않습니다.', 'まず止めて、次にパスワードを変えます。ログは消しません。'],
    use: ['有人用了假密码时，打开「{intrusions}」看 KYUU 建议怎么做。要在页面上批准封锁，在 kyuu.yaml 里写 {mode}，启动控制台时加 {interactive}。', 'When someone uses a fake password, open {intrusions} to see what KYUU suggests. To approve blocks on the page, set {mode} in kyuu.yaml and start the console with {interactive}.', '누가 가짜 비밀번호를 쓰면 “{intrusions}”에서 KYUU의 제안을 확인하세요. 화면에서 차단을 승인하려면 kyuu.yaml에 {mode}을(를) 적고, 콘솔을 {interactive} 옵션으로 시작하세요.', '誰かが偽パスワードを使ったら、「{intrusions}」で KYUU の提案を見ます。画面でブロックを承認するには、kyuu.yaml に {mode} と書き、コンソールを {interactive} 付きで起動します。'],
  },
];

// out: the internet reaches it. used: it is on the list of flaws exploited in the wild.
// no: why it is not the first one to fix.
const OUT_KEY = ['他碰得到，但得先有钥匙。还有更急的。', 'He can reach it, but he needs a key first. Something else is more urgent.', '손은 닿지만 먼저 키가 있어야 합니다. 더 급한 것이 있습니다.', '手は届きますが、先に鍵が要ります。もっと急ぐものがあります。'];
const INSIDE = ['他在街上碰不到这个。先修他碰得到的。', 'He can’t reach this from the street. First fix what he can reach.', '거리에서는 손이 닿지 않습니다. 닿는 것부터 고치세요.', '通りからは手が届きません。届くものを先に直します。'];
const part = (name) => [`${name} 组件有漏洞`, `The component ${name} has a flaw`, `구성 요소 ${name}에 취약점이 있습니다`, `コンポーネント ${name} に脆弱性があります`];
export const PROBLEMS = [
  { id: 'bcff90f1', host: 'host-01', icon: 'key', out: true, no: OUT_KEY, t: ['deploy_old 的登录钥匙没人认领', 'Nobody owns the login key for deploy_old', 'deploy_old의 로그인 키에 주인이 없습니다', 'deploy_old のログイン鍵に持ち主がいません'] },
  { id: '5677d96d', host: 'host-01', icon: 'door', out: true, no: OUT_KEY, t: ['远程登录对全网开放', 'Remote login is open to the internet', '원격 로그인이 인터넷에 열려 있습니다', 'リモートログインが外部に公開されています'] },
  { id: '2d77a1f2', host: 'host-01', icon: 'person', no: INSIDE, t: ['dev_temp 不用密码就能当管理员', 'dev_temp can become admin without a password', 'dev_temp 계정이 비밀번호 없이 관리자가 될 수 있습니다', 'dev_temp がパスワードなしで管理者になれます'] },
  { id: 'afab9c92', host: 'host-02', icon: 'wrench', out: true, used: true, t: ['Jenkins 发布工具有漏洞', 'The release tool Jenkins has a flaw', '배포 도구 Jenkins에 취약점이 있습니다', 'リリース用ツール Jenkins に脆弱性があります'] },
  { id: '6c6ffcf2', host: 'host-02', icon: 'db', out: true, no: ['这个也急，下一关就修。但有个漏洞，他现在就在用。', 'This is urgent too, and it is the next level. But there is a flaw he is using right now.', '이것도 급하지만 다음 스테이지에서 고칩니다. 공격자가 지금 쓰고 있는 취약점이 따로 있습니다.', 'これも急ぎますが、次のステージで直します。攻撃者が今使っている脆弱性がほかにあります。'], t: ['谁都能连上 Redis 数据库', 'Anyone can reach the Redis database', '누구나 Redis 데이터베이스에 접속할 수 있습니다', '誰でも Redis データベースに接続できます'] },
  { id: 'ee945636', host: 'host-02', icon: 'door', out: true, no: ['他碰得到，但得先猜中密码。下一关就关上这扇门。', 'He can reach it, but he has to guess a password first. The next level closes this door.', '손은 닿지만 먼저 비밀번호를 알아맞혀야 합니다. 다음 스테이지에서 이 문을 닫습니다.', '手は届きますが、先にパスワードを当てる必要があります。次のステージでこのドアを閉めます。'], t: ['Jenkins 的登录页对全网开放', 'The sign-in page of Jenkins is open to the internet', 'Jenkins 로그인 화면이 인터넷에 열려 있습니다', 'Jenkins のログイン画面が外部に公開されています'] },
  { id: '538d6e1f', host: 'host-02', icon: 'db', no: INSIDE, t: ['PostgreSQL 数据库有漏洞', 'The PostgreSQL database has a flaw', 'PostgreSQL 데이터베이스에 취약점이 있습니다', 'PostgreSQL データベースに脆弱性があります'] },
  { id: '0f8d0090', host: 'host-02', icon: 'person', no: INSIDE, t: ['旧账号 backup_test 还能登录', 'The old account backup_test still works', '오래된 계정 backup_test로 아직 로그인할 수 있습니다', '古いアカウント backup_test がまだ使えます'] },
  { id: '3bfe7436', host: 'host-02', icon: 'code', no: ['它装着，但没在运行。可以等。', 'It is installed but not running. It can wait.', '설치되어 있지만 실행 중이 아닙니다. 나중에 해도 됩니다.', '入っていますが、動いていません。後でも間に合います。'], t: ['curl 下载工具有漏洞', 'The download tool curl has a flaw', '다운로드 도구 curl에 취약점이 있습니다', 'ダウンロードツール curl に脆弱性があります'] },
  { id: '5f5972fe', host: 'host-03', icon: 'box', no: INSIDE, t: ['2 个容器能控制整台服务器', '2 containers can control the whole server', '컨테이너 2개가 서버 전체를 제어할 수 있습니다', '2 個のコンテナがサーバー全体を操作できます'] },
  { id: 'c150a786', host: 'host-03', icon: 'file', no: INSIDE, t: ['配置文件里的数据库密码，每个账号都能读', 'Every account can read the database password in a config file', '설정 파일의 데이터베이스 비밀번호를 모든 계정이 읽을 수 있습니다', '設定ファイルにあるデータベースのパスワードを、どのアカウントでも読めます'] },
  { id: '10878041', host: 'host-03', icon: 'key', no: INSIDE, t: ['.env 文件里的密钥，每个账号都能读', 'Every account can read the keys in the .env file', '.env 파일의 키를 모든 계정이 읽을 수 있습니다', '.env ファイルにあるキーを、どのアカウントでも読めます'] },
  { id: '3e5d70a5', host: 'host-03', icon: 'code', no: INSIDE, t: part('golang.org/x/net') },
  { id: 'f6989f7f', host: 'host-03', icon: 'code', no: INSIDE, t: part('semver') },
  { id: '3c7e1443', host: 'host-03', icon: 'code', no: INSIDE, t: part('axios') },
];
// Doors on the street side of each house. Decoration, but no fewer than the ports open to the internet.
export const HOSTS = { 'host-01': 1, 'host-02': 3, 'host-03': 2 };

// Level 2: the ports of host-02 that face the internet.
export const DOORS = [
  { id: 'web', port: 80, icon: 'web', name: ['官网', 'Website', '홈페이지', '公式サイト'], who: ['客人用', 'for visitors', '손님용', 'お客さん用'], knock: ['公司官网，本来就给客人看。', 'The company website. It is there for visitors.', '회사 홈페이지입니다. 원래 손님에게 보여 주는 곳입니다.', '会社のサイトです。もともとお客さんに見せるものです。'] },
  { id: 'redis', port: 6379, icon: 'db', name: ['Redis', 'Redis', 'Redis', 'Redis'], who: ['官网自己用', 'for the website', '홈페이지 내부용', 'サイトの内部用'], knock: ['没有密码，直接进来了！里面的数据随便看，随便删。', 'No password, straight in! All the data is there to read or delete.', '비밀번호가 없어 바로 들어왔습니다! 데이터를 마음대로 보고 지울 수 있습니다.', 'パスワードなしで入れました！中のデータは見放題、消し放題です。'] },
  { id: 'jenkins', port: 8080, icon: 'wrench', name: ['Jenkins', 'Jenkins', 'Jenkins', 'Jenkins'], who: ['员工用', 'for staff', '직원용', '社員用'], knock: ['员工发布程序的工具。没人拦着，可以慢慢试密码。', 'The release tool of the staff. Nobody stops you from guessing passwords.', '직원이 프로그램을 배포하는 도구입니다. 막는 사람이 없어 비밀번호를 천천히 시도할 수 있습니다.', '社員がプログラムを公開するツールです。誰にも止められず、ゆっくりパスワードを試せます。'] },
];

// Services of host-02 that only the inside reaches.
export const UPSTAIRS = [
  { icon: 'key', name: ['远程登录', 'Remote login', '원격 로그인', 'リモートログイン'] },
  { icon: 'intrusions', name: ['Grafana', 'Grafana', 'Grafana', 'Grafana'] },
  { icon: 'db', name: ['PostgreSQL', 'PostgreSQL', 'PostgreSQL', 'PostgreSQL'] },
];

// Level 3: accounts of the demo servers. The owner comes from the comment of the key, the last use from the login history.
const NOBODY = ['没人认领', 'Nobody', '주인 없음', '持ち主なし'];
const NO_RECORD = ['没有记录', 'No record', '기록 없음', '記録なし'];
export const KEYS = [
  {
    id: 'alice', host: 'host-01', keep: true, who: 'staff',
    owner: ['管理员', 'The administrator', '관리자', '管理者'],
    last: ['今天', 'Today', '오늘', '今日'],
    can: ['管理整台服务器', 'Manage the whole server', '서버 전체 관리', 'サーバー全体の管理'],
    yes: ['管理员本人，请进。', 'The administrator in person. Come in.', '관리자 본인입니다. 들어오세요.', '管理者本人です。どうぞ。'],
    no: ['alice 就是管理员。收了这把，你自己也进不去。', 'alice is the administrator. Take this key and you lock yourself out.', 'alice가 바로 관리자입니다. 이 키를 회수하면 당신도 들어갈 수 없습니다.', 'alice が管理者です。この鍵を回収すると、あなたも入れなくなります。'],
  },
  {
    id: 'deploy_old', host: 'host-01', who: 'bad',
    owner: ['前外包的笔记本', 'Laptop of a former contractor', '예전 외주 업체의 노트북', '以前の外注先のノート PC'],
    last: ['98 天前', '98 days ago', '98일 전', '98 日前'],
    can: ['控制整台服务器', 'Control the whole server', '서버 전체 제어', 'サーバー全体の操作'],
    yes: ['外包早走了，钥匙落到了他手里。', 'The contractor left long ago. The key ended up with the attacker.', '외주 업체는 떠난 지 오래고, 키는 공격자의 손에 들어갔습니다.', '外注先はとっくに去り、鍵は攻撃者の手に渡っていました。'],
    no: ['外包早走了，98 天没用的钥匙\u200b还能控制整台服务器。', 'The contractor left long ago. A key idle for 98 days still controls the whole server.', '외주 업체는 떠난 지 오래입니다. 98일 동안 쓰지 않은 키가 아직 서버 전체를 제어합니다.', '外注先はとっくに去りました。98 日間使われていない鍵で、まだサーバー全体を操作できます。'],
  },
  {
    id: 'kyuu-ro', host: 'host-01', keep: true, who: 'kyuu',
    owner: ['KYUU 体检用', 'KYUU, for checkups', 'KYUU 점검용', 'KYUU の点検用'],
    last: ['5 分钟前', '5 minutes ago', '5분 전', '5 分前'],
    can: ['只能看，不能改', 'Look, but not change', '보기만 가능, 변경 불가', '見るだけ、変更は不可'],
    yes: ['KYUU 每次体检都用它，只看不改。', 'KYUU uses it for every checkup. It looks and changes nothing.', 'KYUU가 점검할 때마다 씁니다. 보기만 하고 바꾸지 않습니다.', 'KYUU が点検のたびに使います。見るだけで、変更はしません。'],
    no: ['这把是 KYUU 的。收了它，体检就停了。', 'This one belongs to KYUU. Without it the checkups stop.', 'KYUU의 키입니다. 회수하면 점검이 멈춥니다.', 'KYUU の鍵です。回収すると点検が止まります。'],
  },
  {
    id: 'dev_temp', host: 'host-01', who: 'bad', owner: NOBODY, last: NO_RECORD,
    can: ['不用密码就能当管理员', 'Become admin without a password', '비밀번호 없이 관리자 되기', 'パスワードなしで管理者になる'],
    yes: ['又是他。临时账号用完没删，谁都能捡。', 'Him again. The temporary account was never deleted, so anyone could pick it up.', '또 공격자였습니다. 지우지 않은 임시 계정은 누구나 주울 수 있습니다.', 'また攻撃者です。消し忘れた一時アカウントは、誰でも拾えます。'],
    no: ['临时账号，没人认领，还能当管理员。', 'A temporary account that nobody owns, and it can become admin.', '주인 없는 임시 계정인데 관리자까지 될 수 있습니다.', '持ち主のいない一時アカウントなのに、管理者になれます。'],
  },
  {
    id: 'backup_test', host: 'host-02', who: 'bad', owner: NOBODY, last: NO_RECORD,
    can: ['普通登录', 'Normal login', '일반 로그인', '通常のログイン'],
    yes: ['还是他。', 'Him once more.', '이번에도 공격자였습니다.', 'これも攻撃者です。'],
    no: ['没人认领，也没人用过，留着只会被人捡走。', 'Nobody owns it and nobody has used it. Someone else will pick it up.', '주인도 없고 쓴 적도 없습니다. 남겨 두면 누군가 주워 갑니다.', '持ち主もなく、使われた記録もありません。残しておくと誰かに拾われます。'],
  },
];

// Level 4: the lure rooms are the three places where `kyuu demo` recommends decoys.
export const ROOMS = [
  { id: 'alice', icon: 'person', path: '/home/alice', name: ['alice 的文件夹', 'alice’s folder', 'alice의 폴더', 'alice のフォルダー'], no: ['alice 天天翻自己的文件夹，会误用假密码。', 'alice opens her folder every day and would use the fake password by mistake.', 'alice는 자기 폴더를 매일 열기 때문에 가짜 비밀번호를 실수로 쓸 수 있습니다.', 'alice は自分のフォルダーを毎日開くので、偽パスワードを間違えて使います。'] },
  { id: 'old', icon: 'folder', path: '/home/deploy_old', lure: true, name: ['前外包的文件夹', 'Former contractor’s folder', '예전 외주 업체의 폴더', '以前の外注先のフォルダー'] },
  { id: 'site', icon: 'web', path: '/', name: ['官网首页', 'Website home page', '홈페이지 첫 화면', 'サイトのトップページ'], no: ['客人天天看首页，警报会响个没完。', 'Visitors open it all day. The alarm would never stop.', '손님이 매일 여는 곳이라 경보가 끊이지 않습니다.', 'お客さんが毎日見るので、警報が鳴りやみません。'] },
  { id: 'ops', icon: 'db', path: 'compose.yml', lure: true, name: ['真密码旁边', 'Next to the real passwords', '진짜 비밀번호 옆', '本物のパスワードの隣'] },
  { id: 'fonts', icon: 'font', path: '/usr/share/fonts', name: ['字体文件夹', 'Fonts folder', '글꼴 폴더', 'フォントのフォルダー'], no: ['他只找密码，不会去翻字体。', 'He looks for passwords, not for fonts.', '공격자는 비밀번호만 찾습니다. 글꼴은 뒤지지 않습니다.', '攻撃者が探すのはパスワードだけです。フォントは見ません。'] },
  { id: 'env', icon: 'lock', path: '/.env', lure: true, name: ['没公开的网址', 'Unlisted web address', '공개하지 않은 주소', '公開していない URL'] },
];

// Level 5: addresses from the ranges for documentation. The bad one is the intruder of `kyuu demo`.
export const CROWD = [
  { ip: '198.51.100.44', bad: true },
  { ip: '198.51.100.41' },
  { ip: '203.0.113.44' },
  { ip: '198.51.100.14' },
];
// {h}: every server he reached. The right order is isolate, block, change the passwords.
export const RESPONSE = {
  first: {
    title: ['警报！host-01 的\n假密码被人用了。', 'Alarm! Someone used the\nfake password on host-01.', '경보! 누군가 host-01의\n가짜 비밀번호를 썼습니다.', '警報！host-01 の\n偽パスワードが使われました。'],
    sub: ['他正往隔壁走。先做什么？', 'He is on his way next door. What comes first?', '옆 서버로 가고 있습니다. 무엇부터 할까요?', '隣へ向かっています。まず何をしますか？'],
    options: [
      { id: 'isolate', icon: 'lock', ok: true, t: ['隔离 {h}', 'Isolate {h}', '{h} 격리', '{h} を隔離'] },
      { id: 'rotate', icon: 'key', t: ['马上换密码', 'Change the passwords', '바로 비밀번호 바꾸기', 'すぐにパスワードを変更'], no: ['他还在里面，新密码他也看得到。', 'He is still inside and sees the new ones too.', '공격자가 아직 안에 있어 새 비밀번호도 볼 수 있습니다.', '攻撃者はまだ中にいて、新しいパスワードも見えます。'] },
      { id: 'reboot', icon: 'power', t: ['关机重启', 'Restart the server', '서버 다시 시작', 'サーバーを再起動'], no: ['一重启，内存里的痕迹就没了。', 'A restart wipes the traces in memory.', '다시 시작하면 메모리에 남은 흔적이 사라집니다.', '再起動すると、メモリーに残った跡が消えます。'] },
    ],
  },
  last: {
    title: ['封住了。\n可他翻过 {h}。', 'Blocked.\nBut he searched {h}.', '차단했습니다.\n하지만 뒤진 곳이 있습니다: {h}', 'ブロックしました。\nでも {h} の中を調べられました。'],
    sub: ['接下来做什么？', 'What comes next?', '다음은 무엇을 할까요?', '次は何をしますか？'],
    options: [
      { id: 'change', icon: 'key', ok: true, t: ['换掉 {h} 的密码', 'Change the passwords on {h}', '{h}의 비밀번호 바꾸기', '{h} のパスワードを変更'] },
      { id: 'wipe', icon: 'bin', t: ['删掉日志', 'Delete the logs', '로그 지우기', 'ログを削除'], no: ['日志没了，就查不出他动过什么。', 'Without the logs, nobody can tell what he touched.', '로그가 없으면 공격자가 무엇을 건드렸는지 알 수 없습니다.', 'ログがないと、何を触られたか調べられません。'] },
      { id: 'strike', icon: 'thief', t: ['黑回他那台电脑', 'Hack his computer', '공격자 컴퓨터 해킹하기', '相手のパソコンに侵入'], no: ['那台多半也是被他占的，反击还违法。', 'He most likely hijacked that one too, and striking back is illegal.', '그 컴퓨터도 빼앗은 것일 가능성이 크고, 반격은 불법입니다.', 'それも乗っ取られたパソコンの可能性が高く、反撃は違法です。'] },
    ],
  },
};
