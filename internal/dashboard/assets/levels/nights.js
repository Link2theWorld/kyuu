// The five nights and their questions. Each text is [zh, en, ko, ja].
// A question: who asks, the question, the answers and why the right one is right. The first answer is the right one;
// the page shuffles them. An answer is [picture, text]. rows: the answers are lines to read, without pictures.
const q = (id, who, ask, opts, why, more) => ({ id, who, ask, opts, why, ...more });
const rows = { look: 'rows' };
const mono = { look: 'rows', mono: true };

export const NIGHTS = [
  {
    n: 1, place: 'clinic', page: 'alerts', card: 'crack',
    name: ['体检', 'Checkup', '점검', '点検'],
    learn: ['先修外面碰得到、坏人正在用的。', 'First fix what the outside can reach and attackers already use.', '밖에서 닿고 공격자가 이미 쓰는 것부터 고칩니다.', '外から届き、攻撃者がすでに使っているものから直します。'],
    use: ['打开「{page}」，从第一条修起。', 'Open {page} and start at the top.', '“{page}”을(를) 열고 맨 위부터 고치세요.', '「{page}」を開き、一番上から直します。'],
    lessons: [
      [
        q('server', 'bird', ['这个小镇归你守了。\n服务器是什么？', 'This town is yours to guard.\nWhat is a server?', '이제 이 마을은 당신이 지킵니다.\n서버란 무엇일까요?', 'この町を守るのは、あなたです。\nサーバーとは何でしょう？'], [
          ['server', ['一台不关机的电脑', 'A computer that never sleeps', '꺼지지 않는 컴퓨터', '電源を切らないパソコン']],
          ['cable', ['一根网线', 'A network cable', '네트워크 케이블', 'LAN ケーブル']],
          ['phone', ['一个手机应用', 'A phone app', '휴대폰 앱', 'スマホのアプリ']],
        ], ['网站和数据都住在里面。', 'Websites and data live inside it.', '웹사이트와 데이터가 그 안에 있습니다.', 'サイトもデータも、その中にあります。']),
        q('flaw', 'bird', ['软件有漏洞，就像什么？', 'A flaw in software is like what?', '소프트웨어의 취약점은 무엇과 같을까요?', 'ソフトの脆弱性は、何に似ていますか？'], [
          ['crack', ['墙上裂了一条缝', 'A crack in the wall', '벽에 난 틈', '壁のひび割れ']],
          ['power', ['家里停电了', 'A power cut', '정전', '停電']],
          ['globe', ['网速很慢', 'Slow internet', '느린 인터넷', '遅いネット']],
        ], ['坏人能从裂缝钻进来。', 'Attackers slip in through the crack.', '공격자는 그 틈으로 들어옵니다.', '攻撃者は、そのひびから入ってきます。']),
        q('patch', 'bird', ['裂缝怎么补？', 'How do you close the crack?', '틈은 어떻게 메울까요?', 'ひびは、どうやってふさぎますか？'], [
          ['patch', ['更新软件', 'Update the software', '소프트웨어 업데이트', 'ソフトを更新する']],
          ['power', ['重启一下', 'Restart it', '다시 시작하기', '再起動する']],
          ['bin', ['清空回收站', 'Empty the trash', '휴지통 비우기', 'ごみ箱を空にする']],
        ], ['新版本，就是补好的墙。', 'The new version is the repaired wall.', '새 버전이 곧 고친 벽입니다.', '新しいバージョンが、直した壁です。']),
        q('favourite', 'coon', ['嘿嘿，我最喜欢哪面墙？', 'Hehe. Which wall do I like best?', '헤헤, 내가 제일 좋아하는 벽은?', 'へへ、おれの好きな壁はどれだ？'], [
          ['crack', ['裂了很久没人补的', 'Cracked for ages, never repaired', '오래 갈라진 채 그대로인 벽', 'ひびがずっと放置された壁']],
          ['patch', ['昨天刚补好的', 'Repaired yesterday', '어제 고친 벽', '昨日直した壁']],
          ['shield', ['有人天天看着的', 'Watched every day', '매일 살펴보는 벽', '毎日見張られている壁']],
        ], ['补丁早就有了，没更新的最先出事。', 'The update was there. Whoever skipped it gets hit first.', '업데이트를 미룬 곳이 가장 먼저 당합니다.', '更新を後回しにした所が、最初に狙われます。']),
        q('firstcrack', 'bird', ['今晚只来得及补一条。\n先补哪条？', 'There is time for one tonight.\nWhich crack first?', '오늘 밤엔 하나만 고칠 수 있습니다.\n어느 틈부터?', '今夜直せるのは 1 つだけ。\nどれから？'], [
          ['shop', ['临街的，伸手就够到', 'On the street, within his reach', '길가라 손이 닿는 틈', '通りに面して、手が届くひび']],
          ['drawer', ['储藏室最里面的', 'Deep in the storeroom', '창고 가장 안쪽 틈', '物置の一番奥のひび']],
          ['book', ['旧工具上的，没人用', 'On an old tool nobody uses', '아무도 안 쓰는 낡은 도구의 틈', '誰も使わない古い道具のひび']],
        ], ['先修外面碰得到的。', 'First fix what the outside can reach.', '밖에서 닿는 것부터 고칩니다.', '外から届くものを先に直します。']),
      ],
      [
        q('urgent', 'bird', ['体检报告来了。哪条最急？', 'The report is here. Which is most urgent?', '점검 결과입니다. 무엇이 가장 급할까요?', '点検の結果です。一番急ぐのは？'], [
          ['', ['外面碰得到，坏人正在用', 'Reachable from outside, attackers use it now', '밖에서 닿고, 공격자가 지금 쓰는 중', '外から届き、攻撃者が今使っている']],
          ['', ['外面碰得到，还没人用', 'Reachable from outside, nobody uses it yet', '밖에서 닿지만, 아직 쓰는 사람 없음', '外から届くが、まだ使われていない']],
          ['', ['外面碰不到，还没人用', 'Not reachable from outside, nobody uses it', '밖에서 안 닿고, 쓰는 사람도 없음', '外から届かず、使われてもいない']],
        ], ['两样都占，今晚就会出事。', 'Both at once means trouble tonight.', '둘 다 해당하면 오늘 밤이 위험합니다.', '両方そろうと、今夜にも被害が出ます。'], rows),
        q('reach', 'bird', ['哪个是外面碰得到的？', 'What can the outside reach?', '밖에서 닿는 것은?', '外から届くのはどれ？'], [
          ['shop', ['公司网站', 'The company website', '회사 웹사이트', '会社のサイト']],
          ['box', ['抽屉里的备份盘', 'A backup disk in a drawer', '서랍 속 백업 디스크', '引き出しのバックアップ']],
          ['laptop', ['没联网的旧电脑', 'An old computer that is offline', '인터넷에 안 연결된 낡은 컴퓨터', 'ネットにつながない古い PC']],
        ], ['客人打得开，坏人也打得开。', 'What visitors can open, attackers can too.', '손님이 열 수 있으면 공격자도 엽니다.', 'お客さんが開けるなら、攻撃者も開けます。']),
        q('nopatch', 'rabbit', ['我店里有个大漏洞，\n可是还没有补丁！', 'My shop has a serious flaw,\nand there is no update yet!', '우리 가게에 큰 취약점이 있는데\n아직 업데이트가 없어요!', 'うちの店に大きな脆弱性が。\nでも更新がまだ無いの！'], [
          ['door-shut', ['先把那扇门关上', 'Close that door for now', '우선 그 문을 닫기', 'ひとまずそのドアを閉める']],
          ['hourglass', ['等补丁出来再说', 'Wait for the update', '업데이트를 기다리기', '更新を待つ']],
          ['note', ['换个更长的密码', 'Set a longer password', '더 긴 비밀번호로 바꾸기', 'パスワードを長くする']],
        ], ['他碰不到，就用不了。', 'What he can’t reach, he can’t use.', '닿지 않으면 쓸 수 없습니다.', '届かなければ、使えません。']),
        q('backup', 'bird', ['动手修之前，先做什么？', 'What comes before the repair?', '고치기 전에 먼저 할 일은?', '直す前に、まず何をしますか？'], [
          ['box', ['留一份备份', 'Make a backup', '백업 만들기', 'バックアップを取る']],
          ['bin', ['清空记录', 'Delete the logs', '기록 지우기', '記録を消す']],
          ['bell', ['关掉警报', 'Turn off the alarm', '경보 끄기', '警報を切る']],
        ], ['改坏了，还能退回去。', 'If it breaks, you can go back.', '잘못돼도 되돌릴 수 있습니다.', '失敗しても、元に戻せます。']),
        q('proof', 'bird', ['更新完了。\n怎么知道真的好了？', 'Updated.\nHow do you know it worked?', '업데이트했습니다.\n정말 고쳐졌는지 어떻게 알까요?', '更新しました。\n本当に直ったと、どう確かめますか？'], [
          ['stethoscope', ['再体检一次', 'Run the check again', '다시 점검하기', 'もう一度点検する']],
          ['coon', ['问问浣熊', 'Ask the raccoon', '너구리에게 물어보기', 'アライグマに聞く']],
          ['calendar', ['过一个月再看', 'Look again in a month', '한 달 뒤에 보기', '1 か月後に見る']],
        ], ['体检不再报，才算修好。', 'It is fixed when the check stays quiet.', '점검에 안 나와야 고친 것입니다.', '点検に出なくなって、初めて直ったと言えます。']),
      ],
    ],
    boss: [
      q('b-wall', 'coon', ['猜猜我先撞哪面墙？', 'Guess which wall I hit first.', '내가 어느 벽부터 부술까?', 'どの壁から破ると思う？'], [
        ['', ['Jenkins，对外开着，有人在攻击', 'Jenkins, open to the internet, under attack', 'Jenkins, 외부에 열림, 공격받는 중', 'Jenkins、外に公開中、攻撃されている']],
        ['', ['PostgreSQL，只对内', 'PostgreSQL, inside only', 'PostgreSQL, 내부 전용', 'PostgreSQL、内部だけ']],
        ['', ['curl，装着没在用', 'curl, installed but not in use', 'curl, 설치만 되어 있음', 'curl、入っているが未使用']],
      ], ['碰得到，又正在用。', 'He can reach it, and it is in use right now.', '닿을 수 있고, 지금 쓰이는 취약점입니다.', '手が届き、今まさに使われています。'], rows),
      q('b-order', 'cat', ['体检说有 12 个问题！\n怎么修？', 'The check found 12 problems!\nWhere do we start?', '문제가 12개나 나왔어요!\n어떻게 고치죠?', '問題が 12 件も！\nどう直しますか？'], [
        ['patch', ['从最上面那条修起', 'Start at the top', '맨 위부터 고치기', '一番上から直す']],
        ['calendar', ['攒到月底一起修', 'Save them for month end', '월말에 몰아서 고치기', '月末にまとめて直す']],
        ['bin', ['把体检关掉', 'Turn off the check', '점검 끄기', '点検をやめる']],
      ], ['KYUU 已经按急不急排好了。', 'KYUU puts the most urgent first.', 'KYUU가 급한 순서로 정리해 둡니다.', 'KYUU が急ぐ順に並べています。']),
      q('b-often', 'bird', ['多久体检一次好？', 'How often should you check?', '얼마나 자주 점검할까요?', '点検はどのくらいの頻度で？'], [
        ['stethoscope', ['每天，自动查', 'Every day, automatically', '매일 자동으로', '毎日、自動で']],
        ['calendar', ['一年一次', 'Once a year', '1년에 한 번', '1 年に 1 回']],
        ['bell', ['出事以后', 'After something happens', '사고가 난 뒤에', '何か起きてから']],
      ], ['新漏洞天天都有。', 'New flaws appear every day.', '새 취약점은 매일 나옵니다.', '新しい脆弱性は毎日見つかります。']),
      q('b-small', 'coon', ['你家这么小，我才不来呢。\n信不信？', 'Your place is tiny. I’d never bother.\nBelieve me?', '이렇게 작은 집엔 안 와.\n믿을래?', 'こんな小さな家、狙わないよ。\n信じる？'], [
        ['shield', ['不信，照样锁好', 'No, lock up anyway', '안 믿고 문단속하기', '信じない。戸締まりする']],
        ['door-open', ['信，睡觉去了', 'Yes, off to bed', '믿고 자러 가기', '信じて寝る']],
      ], ['机器扫遍全网，不挑大小。', 'Bots scan the whole internet, big or small.', '봇은 크기를 가리지 않고 전부 훑습니다.', 'ボットは大小を問わず、全部を調べて回ります。']),
    ],
  },
  {
    n: 2, place: 'gate', page: 'assets', card: 'knock',
    name: ['关门', 'Close the doors', '문 닫기', '戸締まり'],
    learn: ['只有客人要用的门，才对外开。', 'Only the doors that visitors need face the street.', '손님이 쓰는 문만 밖으로 엽니다.', '外に開けるのは、お客さんが使うドアだけです。'],
    use: ['打开「{page}」，数数你开了几扇门。', 'Open {page} and count your open doors.', '“{page}”을(를) 열고 열린 문을 세어 보세요.', '「{page}」を開き、開いているドアを数えます。'],
    lessons: [
      [
        q('port', 'bird', ['服务器上的“端口”像什么？', 'A “port” on a server is like what?', '서버의 ‘포트’는 무엇과 같을까요?', 'サーバーの「ポート」は何に似ていますか？'], [
          ['door-open', ['一扇有编号的门', 'A door with a number', '번호가 붙은 문', '番号の付いたドア']],
          ['cable', ['一根网线', 'A network cable', '네트워크 케이블', 'LAN ケーブル']],
          ['key-gold', ['一把钥匙', 'A key', '열쇠', '鍵']],
        ], ['网站走 443 号门，远程登录走 22 号门。', 'Websites use door 443, remote login door 22.', '웹사이트는 443번, 원격 로그인은 22번 문입니다.', 'サイトは 443 番、リモートログインは 22 番のドアです。']),
        q('scan', 'cat', ['浣熊半夜在街上干嘛？', 'What is the raccoon doing at midnight?', '너구리가 한밤중에 뭘 하는 걸까요?', 'アライグマは夜中に何をしているの？'], [
          ['prints', ['挨家推门，看谁没锁', 'Trying every door for an open one', '집집마다 문을 밀어 보기', '一軒ずつドアを押している']],
          ['mail', ['送信', 'Delivering mail', '편지 배달', '郵便配達']],
          ['book', ['找书看', 'Looking for a book', '책 찾기', '本を探している']],
        ], ['这叫扫描，联网的服务器天天碰到。', 'This is scanning. Every online server sees it daily.', '이것이 스캔입니다. 서버라면 매일 겪습니다.', 'これがスキャンです。サーバーなら毎日受けます。']),
        q('public', 'bird', ['哪扇门该对外开？', 'Which door should face the street?', '밖으로 열어 둘 문은?', '外に開けておくドアは？'], [
          ['shop', ['网站', 'The website', '웹사이트', 'サイト']],
          ['db', ['数据库', 'The database', '데이터베이스', 'データベース']],
          ['toolbox', ['后台工具', 'The admin tool', '관리 도구', '管理ツール']],
        ], ['客人只需要网站这扇门。', 'Visitors only need the website.', '손님에게는 웹사이트만 있으면 됩니다.', 'お客さんに必要なのはサイトだけです。']),
        q('oddport', 'bird', ['哪一行不对劲？', 'Which line looks wrong?', '이상한 줄은?', 'おかしい行はどれ？'], [
          ['', ['6379 数据库 · 谁都能连', '6379 database · anyone', '6379 데이터베이스 · 누구나', '6379 データベース · 誰でも']],
          ['', ['443 网站 · 谁都能连', '443 website · anyone', '443 웹사이트 · 누구나', '443 サイト · 誰でも']],
          ['', ['22 远程登录 · 只有你家', '22 remote login · your home only', '22 원격 로그인 · 우리 집만', '22 リモートログイン · 自宅だけ']],
        ], ['数据库只给网站用，不给街上的人用。', 'The database serves the website, not the street.', '데이터베이스는 웹사이트만 씁니다.', 'データベースを使うのはサイトだけです。'], rows),
        q('nopass', 'rabbit', ['我的数据库没设密码，\n还对外开着……会怎样？', 'My database has no password\nand faces the street. So what?', '우리 데이터베이스는 비밀번호도 없고\n밖으로 열려 있어요. 어떻게 되죠?', 'うちのデータベース、パスワードなしで\n外に開いてるの。どうなる？'], [
          ['coon', ['谁都能看，谁都能删', 'Anyone can read or delete it', '누구나 보고 지울 수 있음', '誰でも見られて、消せる']],
          ['padlock', ['没人知道，很安全', 'Nobody knows, so it is safe', '아무도 모르니 안전함', '誰も知らないから安全']],
          ['shop', ['网站会变快', 'The website gets faster', '웹사이트가 빨라짐', 'サイトが速くなる']],
        ], ['真有人这样丢光了数据。', 'People have lost everything this way.', '실제로 이렇게 데이터를 모두 잃은 곳이 있습니다.', '実際に、これで全データを失った例があります。']),
      ],
      [
        q('keepshop', 'rabbit', ['关门可以，\n可别耽误我做生意！', 'Close doors if you must,\nbut keep my shop open!', '문은 닫아도 되지만\n장사는 해야 해요!', '戸締まりはいいけど、\n商売は止めないでね！'], [
          ['toolbox', ['只关后台工具', 'Close only the admin tool', '관리 도구만 닫기', '管理ツールだけ閉める']],
          ['shop', ['只关网站', 'Close only the website', '웹사이트만 닫기', 'サイトだけ閉める']],
          ['door-shut', ['全都关掉', 'Close everything', '전부 닫기', '全部閉める']],
        ], ['客人照样进得来。', 'Visitors still get in.', '손님은 그대로 들어옵니다.', 'お客さんは今までどおり入れます。']),
        q('firewall', 'bird', ['谁来管每扇门对谁开？', 'Who decides which door opens for whom?', '어느 문을 누구에게 열지 누가 정할까요?', 'どのドアを誰に開けるか、決めるのは？'], [
          ['shield', ['防火墙', 'The firewall', '방화벽', 'ファイアウォール']],
          ['magnifier', ['搜索引擎', 'A search engine', '검색 엔진', '検索エンジン']],
          ['hourglass', ['闹钟', 'An alarm clock', '알람 시계', '目覚まし時計']],
        ], ['防火墙就是守门的。', 'The firewall is the gatekeeper.', '방화벽이 바로 문지기입니다.', 'ファイアウォールは門番です。']),
        q('staffdoor', 'cat', ['后台工具只有同事用，\n门怎么开？', 'Only staff use the admin tool.\nHow should its door open?', '관리 도구는 직원만 써요.\n문은 어떻게 열까요?', '管理ツールを使うのは社員だけ。\nドアはどう開ける？'], [
          ['padlock', ['只让公司的地址连', 'Only for the office address', '회사 주소에서만 연결', '会社のアドレスだけに開ける']],
          ['globe', ['对所有人开，不说出去', 'For everyone, but keep it quiet', '모두에게 열고 비밀로 하기', '全員に開けて、内緒にする']],
          ['bin', ['把工具删了', 'Delete the tool', '도구 삭제하기', 'ツールを消す']],
        ], ['藏着没用，扫一遍就找到了。', 'Hiding fails. One scan finds it.', '숨겨도 스캔 한 번이면 찾습니다.', '隠しても、スキャンですぐ見つかります。']),
        q('lockout', 'bird', ['改防火墙，最怕什么？', 'What is the big risk with firewall changes?', '방화벽을 바꿀 때 가장 조심할 것은?', 'ファイアウォールの変更で一番怖いのは？'], [
          ['key-gold', ['把自己锁在外面', 'Locking yourself out', '나까지 못 들어가는 것', '自分が締め出されること']],
          ['hourglass', ['改得太慢', 'Being too slow', '너무 느린 것', '時間がかかること']],
          ['bell', ['吵醒邻居', 'Waking the neighbours', '이웃을 깨우는 것', '近所を起こすこと']],
        ], ['先留好自己那扇门，再关别的。', 'Keep your own door first, then close the rest.', '내 문부터 남기고 나머지를 닫습니다.', '自分のドアを残してから、ほかを閉めます。']),
        q('movessh', 'cat', ['远程登录从 22 号门\n搬到 2222 号，就安全了吧？', 'I moved remote login from door 22\nto 2222. Safe now?', '원격 로그인을 22번에서\n2222번으로 옮기면 안전하죠?', 'リモートログインを 22 番から\n2222 番へ移せば安全？'], [
          ['prints', ['不够，他还是找得到', 'Not enough, he still finds it', '부족함, 그래도 찾아냄', '足りない。それでも見つかる']],
          ['padlock', ['够了，他只认 22', 'Enough, he only knows 22', '충분함, 22번만 아니까', '十分。22 番しか知らない']],
        ], ['换门牌没用，换把好锁才有用。', 'A new number helps little. A good lock helps.', '번호보다 좋은 자물쇠가 중요합니다.', '番号より、良い鍵が大事です。']),
      ],
    ],
    boss: [
      q('b-door', 'coon', ['三扇门，我先推哪扇？', 'Three doors. Which do I push first?', '문이 세 개. 어디부터 밀까?', 'ドアは 3 つ。どれから押そうか？'], [
        ['', ['6379 数据库 · 对外 · 没密码', '6379 database · public · no password', '6379 데이터베이스 · 공개 · 비밀번호 없음', '6379 データベース · 公開 · パスワードなし']],
        ['', ['443 网站 · 对外 · 刚更新', '443 website · public · just updated', '443 웹사이트 · 공개 · 최신', '443 サイト · 公開 · 更新したて']],
        ['', ['5432 数据库 · 只对内', '5432 database · inside only', '5432 데이터베이스 · 내부 전용', '5432 データベース · 内部だけ']],
      ], ['没密码的门，一推就开。', 'No password means one push.', '비밀번호가 없으면 밀기만 해도 열립니다.', 'パスワードがなければ、押すだけで開きます。'], rows),
      q('b-inside', 'coon', ['“只对内”的门，\n我在街上推得动吗？', 'Can I push an “inside only” door\nfrom the street?', '‘내부 전용’ 문을\n길에서 밀 수 있을까?', '「内部だけ」のドア、\n通りから押せるか？'], [
        ['door-shut', ['推不动', 'No', '밀 수 없음', '押せない']],
        ['door-open', ['推得动', 'Yes', '밀 수 있음', '押せる']],
      ], ['街上根本看不到这扇门。', 'From the street, that door does not exist.', '길에서는 그 문이 보이지도 않습니다.', '通りからは、そのドアが見えません。']),
      q('b-newdoor', 'bird', ['今天多出一扇门，\n昨天还没有。怎么办？', 'There is a new door today.\nIt wasn’t there yesterday.', '오늘 문이 하나 늘었습니다.\n어제는 없었는데요.', '今日、ドアが 1 つ増えています。\n昨日はなかったのに。'], [
        ['magnifier', ['查清是谁开的', 'Find out who opened it', '누가 열었는지 확인하기', '誰が開けたか調べる']],
        ['hourglass', ['先放着', 'Leave it for now', '그냥 두기', 'そのままにする']],
        ['power', ['重装服务器', 'Reinstall the server', '서버 다시 설치하기', 'サーバーを入れ直す']],
      ], ['用不着，就关上。', 'If nobody needs it, close it.', '필요 없으면 닫습니다.', '要らなければ閉めます。']),
      q('b-hidden', 'rabbit', ['后台网址这么长，\n没人猜得到吧？', 'My admin address is so long.\nNobody can guess it, right?', '관리자 주소가 이렇게 긴데\n아무도 모르겠죠?', '管理画面の URL、こんなに長いの。\n誰にも分からないよね？'], [
        ['padlock', ['照样要加锁', 'Lock it anyway', '그래도 잠가야 함', 'それでも鍵を掛ける']],
        ['book', ['够长就安全', 'Long means safe', '길면 안전함', '長ければ安全']],
      ], ['藏起来不等于锁上。', 'Hidden is not locked.', '숨긴 것과 잠근 것은 다릅니다.', '隠すことと、鍵を掛けることは違います。']),
    ],
  },
  {
    n: 3, place: 'keys', page: 'alerts', card: 'keyring',
    name: ['收钥匙', 'Collect the keys', '열쇠 회수', '鍵の回収'],
    learn: ['人走了，钥匙不会自己失效。', 'People leave. Their keys keep working.', '사람은 떠나도 열쇠는 그대로 열립니다.', '人が去っても、鍵は使えたままです。'],
    use: ['打开「{page}」，找没人认领的钥匙。', 'Open {page} and look for keys nobody owns.', '“{page}”을(를) 열고 주인 없는 키를 찾아보세요.', '「{page}」を開き、持ち主のいない鍵を探します。'],
    lessons: [
      [
        q('oldkey', 'bird', ['前同事走了。\n他的钥匙呢？', 'A colleague has left.\nWhat about his key?', '동료가 회사를 떠났습니다.\n그 사람의 열쇠는?', '同僚が会社を去りました。\nその人の鍵は？'], [
          ['key-rusty', ['还能开门，得收回来', 'It still works, take it back', '아직 열리니 회수하기', 'まだ使えるので回収する']],
          ['hourglass', ['过几天自己失效', 'It expires on its own', '며칠 뒤 저절로 무효', '数日で自然に無効になる']],
          ['mail', ['请他别用就行', 'Just ask him not to use it', '쓰지 말라고 부탁하기', '使わないよう頼む']],
        ], ['钥匙不会自己失效。', 'Keys do not expire by themselves.', '열쇠는 저절로 무효가 되지 않습니다.', '鍵は自然には無効になりません。']),
        q('whichkey', 'bird', ['收走哪把？', 'Which key do you take back?', '어느 열쇠를 회수할까요?', 'どの鍵を回収しますか？'], [
          ['', ['deploy_old · 前外包 · 98 天没用', 'deploy_old · ex-contractor · idle 98 days', 'deploy_old · 예전 외주 · 98일째 미사용', 'deploy_old · 元外注先 · 98 日未使用']],
          ['', ['alice · 管理员 · 今天用过', 'alice · administrator · used today', 'alice · 관리자 · 오늘 사용', 'alice · 管理者 · 今日使用']],
          ['', ['kyuu-ro · 体检用 · 5 分钟前', 'kyuu-ro · for checkups · 5 minutes ago', 'kyuu-ro · 점검용 · 5분 전', 'kyuu-ro · 点検用 · 5 分前']],
        ], ['没人用、没人认的，先收。', 'Unused and unclaimed goes first.', '쓰지도 않고 주인도 없는 것부터입니다.', '使われず、持ち主もいない鍵からです。'], rows),
        q('ownkey', 'cat', ['我是管理员 alice，\n天天要进门。', 'I am alice, the administrator.\nI come in every day.', '저는 관리자 alice예요.\n매일 들어와야 해요.', '管理者の alice です。\n毎日入ります。'], [
          ['door-open', ['请进，钥匙留着', 'Come in, keep your key', '들어오세요, 열쇠는 그대로', 'どうぞ。鍵はそのままで']],
          ['bin', ['钥匙没收', 'Hand over the key', '열쇠 압수', '鍵は没収です']],
        ], ['收错了，自己人就进不来了。', 'Take the wrong key and you lock out your own people.', '잘못 회수하면 우리 편이 못 들어옵니다.', '間違えると、味方が入れなくなります。']),
        q('readonly', 'bird', ['我来体检，只看不改。\n给我哪种钥匙？', 'I only look and change nothing.\nWhich key do I get?', '저는 보기만 하고 바꾸지 않아요.\n어떤 열쇠를 줄까요?', 'わたしは見るだけで、変えません。\nどの鍵をくれますか？'], [
          ['magnifier', ['只能看的', 'One that can only look', '보기만 되는 열쇠', '見るだけの鍵']],
          ['crown', ['什么都能做的', 'One that can do everything', '뭐든 할 수 있는 열쇠', '何でもできる鍵']],
          ['key-rusty', ['前同事那把', 'The ex-colleague’s key', '예전 동료의 열쇠', '元同僚の鍵']],
        ], ['权限给得少，丢了也不怕。', 'Fewer rights, less harm if it is lost.', '권한이 적으면 잃어버려도 피해가 작습니다.', '権限が少なければ、なくしても被害は小さいです。']),
        q('sshkey', 'bird', ['哪样更难仿造？', 'Which is harder to fake?', '어느 쪽이 위조하기 어려울까요?', '偽造しにくいのは？'], [
          ['key-gold', ['密钥文件', 'A key file', '키 파일', '鍵ファイル']],
          ['note', ['8 位密码', 'An 8-character password', '8자리 비밀번호', '8 文字のパスワード']],
          ['calendar', ['你的生日', 'Your birthday', '내 생일', '誕生日']],
        ], ['密钥长到根本猜不完。', 'A key is far too long to guess.', '키는 너무 길어서 알아맞힐 수 없습니다.', '鍵は長すぎて、当てられません。']),
      ],
      [
        q('brute', 'cat', ['有人一分钟试了 500 个密码！', 'Someone tried 500 passwords in a minute!', '누가 1분에 비밀번호를 500번 시도했어요!', '1 分間に 500 回もパスワードを試した人が！'], [
          ['dice', ['机器在猜密码', 'A machine is guessing', '기계가 알아맞히는 중', '機械が当てようとしている']],
          ['cat', ['是我记性不好', 'You forgot your password', '비밀번호를 잊은 것', 'パスワードを忘れただけ']],
          ['globe', ['网络卡了', 'The network is slow', '네트워크가 느린 것', '通信が遅いだけ']],
        ], ['人打不了这么快。', 'No person types that fast.', '사람은 그렇게 빨리 못 칩니다.', '人はそんなに速く打てません。']),
        q('noguess', 'bird', ['怎么让他没法猜？', 'How do you stop the guessing?', '아예 못 맞히게 하려면?', '当てられないようにするには？'], [
          ['key-gold', ['只认密钥，不认密码', 'Accept keys, not passwords', '키만 받고 비밀번호는 안 받기', '鍵だけ受け付ける']],
          ['note', ['密码改成 12345678', 'Set 12345678 as password', '12345678로 바꾸기', '12345678 に変える']],
          ['bell', ['把警报关掉', 'Turn off the alarm', '경보 끄기', '警報を切る']],
        ], ['没有密码可猜，他就白忙了。', 'With no password to guess, he wastes his time.', '맞힐 비밀번호가 없으면 헛수고입니다.', '当てるものがなければ、むだ骨です。']),
        q('reuse', 'rabbit', ['我三个网站\n都用同一个密码，好记！', 'One password for three sites.\nSo easy to remember!', '사이트 세 곳 모두\n같은 비밀번호예요. 편하죠!', '3 つのサイトで同じパスワード。\n覚えやすいでしょ！'], [
          ['key-rusty', ['一处泄露，三处全开', 'One leak opens all three', '한 곳이 새면 셋 다 열림', '1 つ漏れると 3 つとも開く']],
          ['padlock', ['好记，更安全', 'Easy means safer', '외우기 쉬워 더 안전함', '覚えやすくて安全']],
          ['hourglass', ['登录更快', 'Faster to log in', '로그인이 빨라짐', 'ログインが速い']],
        ], ['一把钥匙只开一扇门。', 'One key, one door.', '열쇠 하나에 문 하나입니다.', '1 本の鍵で開けるドアは 1 つです。']),
        q('strong', 'bird', ['哪个密码最难猜？', 'Which password is hardest to guess?', '가장 알아맞히기 어려운 비밀번호는?', '一番当てにくいパスワードは？'], [
          ['', ['铁锅-云朵-地铁-橡皮', 'kettle-cloud-metro-eraser', '냄비-구름-지하철-지우개', 'なべ-くも-ちかてつ-けしごむ']],
          ['', ['Summer2026!', 'Summer2026!', 'Summer2026!', 'Summer2026!']],
          ['', ['admin888', 'admin888', 'admin888', 'admin888']],
        ], ['够长，又没规律。', 'It is long and follows no pattern.', '길고 규칙이 없습니다.', '長くて、規則性がありません。'], mono),
        q('twostep', 'cat', ['密码对了，还要手机点一下。\n多这一步干嘛？', 'The password is right, and I still\nhave to tap my phone. Why?', '비밀번호가 맞아도\n휴대폰을 눌러야 해요. 왜죠?', 'パスワードが合っても\nスマホの確認が要るの。なぜ？'], [
          ['phone', ['密码被偷，他也进不来', 'A stolen password is not enough', '비밀번호를 훔쳐도 못 들어옴', '盗まれても入られない']],
          ['hourglass', ['让人多等一会儿', 'To make people wait', '기다리게 하려고', '待たせるため']],
          ['power', ['提醒手机充电', 'To remind you to charge', '충전을 알려 주려고', '充電を促すため']],
        ], ['这叫两步验证，能开就开。', 'This is two-step login. Turn it on wherever you can.', '2단계 인증입니다. 켤 수 있으면 켜세요.', '2 段階認証です。使えるなら使いましょう。']),
      ],
    ],
    boss: [
      q('b-login', 'bird', ['哪次登录最可疑？', 'Which login looks suspicious?', '가장 수상한 로그인은?', '一番あやしいログインは？'], [
        ['', ['backup_test · 凌晨 3 点 · 没见过的地址', 'backup_test · 3 a.m. · unknown address', 'backup_test · 새벽 3시 · 처음 보는 주소', 'backup_test · 午前 3 時 · 知らないアドレス']],
        ['', ['alice · 上午 9 点 · 自己的电脑', 'alice · 9 a.m. · her own computer', 'alice · 오전 9시 · 본인 컴퓨터', 'alice · 午前 9 時 · 自分の PC']],
        ['', ['kyuu-ro · 每 15 分钟 · 只看不改', 'kyuu-ro · every 15 minutes · read-only', 'kyuu-ro · 15분마다 · 읽기 전용', 'kyuu-ro · 15 分ごと · 読み取りのみ']],
      ], ['没人认领的账号，自己动了。', 'An account nobody owns has come alive.', '주인 없는 계정이 움직였습니다.', '持ち主のいないアカウントが動きました。'], rows),
      q('b-temp', 'cat', ['临时账号 dev_temp\n不用密码就能当管理员……', 'The temporary account dev_temp\nbecomes admin without a password…', '임시 계정 dev_temp가\n비밀번호 없이 관리자가 돼요…', '一時アカウント dev_temp が、\nパスワードなしで管理者に…'], [
        ['bin', ['删掉它', 'Delete it', '삭제하기', '削除する']],
        ['crown', ['留着应急', 'Keep it for emergencies', '비상용으로 두기', '非常用に残す']],
        ['calendar', ['下个月再说', 'Next month', '다음 달에 보기', '来月考える']],
      ], ['临时的最容易忘，也最好捡。', 'Temporary things get forgotten, then found.', '임시 계정은 잊히고, 누군가 줍습니다.', '一時的なものほど忘れられ、拾われます。']),
      q('b-found', 'coon', ['我在地上捡到一把钥匙，\n让我进去吧？', 'I found a key on the ground.\nLet me in?', '바닥에서 열쇠를 주웠어.\n들여보내 줄래?', '鍵を拾ったんだ。\n入れてくれよ。'], [
        ['padlock', ['作废它，换一把新的', 'Cancel it and make a new one', '무효로 하고 새로 만들기', '無効にして、新しく作る']],
        ['door-open', ['让他试试看', 'Let him try', '한번 써 보게 하기', '試させてみる']],
        ['hourglass', ['等他还回来', 'Wait until he returns it', '돌려줄 때까지 기다리기', '返すのを待つ']],
      ], ['丢过的钥匙，找回来也不能用。', 'A lost key is dead, even if it comes back.', '잃어버린 열쇠는 되찾아도 못 씁니다.', 'なくした鍵は、戻ってきても使えません。']),
      q('b-leak', 'rabbit', ['糟了，\n我把密钥发到群里了！', 'Oh no,\nI posted my key in the group chat!', '큰일이에요,\n단체방에 키를 올렸어요!', 'どうしよう、\nグループに鍵を送っちゃった！'], [
        ['key-gold', ['马上换一把新的', 'Replace it right away', '바로 새 키로 바꾸기', 'すぐ新しい鍵に替える']],
        ['bin', ['撤回消息就行', 'Just delete the message', '메시지만 지우기', 'メッセージを消すだけ']],
        ['note', ['叫大家别看', 'Ask everyone not to look', '보지 말라고 부탁하기', '見ないよう頼む']],
      ], ['发出去的，就当已经丢了。', 'Once sent, treat it as lost.', '보낸 순간 잃어버린 것입니다.', '送ってしまったら、なくしたのと同じです。']),
    ],
  },
  {
    n: 4, place: 'store', page: 'protection', card: 'drawers',
    name: ['放诱饵', 'Set the decoys', '미끼 놓기', 'おとりを置く'],
    learn: ['假密码放在没人碰的地方，谁用谁就是贼。', 'Put fake passwords where nobody goes. Whoever uses one is the thief.', '아무도 안 가는 곳에 가짜 비밀번호를 둡니다. 쓰는 사람이 도둑입니다.', '偽パスワードは誰も触らない場所に。使った人が泥棒です。'],
    use: ['打开「{page}」，看 KYUU 建议把诱饵放在哪。', 'Open {page} to see where KYUU would put decoys.', '“{page}”을(를) 열고 KYUU가 추천하는 미끼 위치를 확인하세요.', '「{page}」を開き、KYUU がすすめるおとりの場所を見ます。'],
    lessons: [
      [
        q('decoy', 'bird', ['我准备了一张假密码。\n它有什么用？', 'I made a fake password.\nWhat is it good for?', '가짜 비밀번호를 준비했어요.\n어디에 쓸까요?', '偽パスワードを用意しました。\n何の役に立つでしょう？'], [
          ['bell', ['谁用了，谁就是贼', 'Whoever uses it is the thief', '쓰는 사람이 도둑', '使った人が泥棒']],
          ['padlock', ['让门更结实', 'It makes the door stronger', '문을 더 튼튼하게', 'ドアを頑丈にする']],
          ['phone', ['忘了密码时顶上', 'A spare when you forget yours', '비밀번호를 잊었을 때 대신', '忘れたときの代わり']],
        ], ['自己人不会用它，一用就响。', 'Your own people never use it, so any use rings the bell.', '우리 편은 쓰지 않으니, 쓰이면 바로 울립니다.', '味方は使わないので、使われたらすぐ鳴ります。']),
        q('where', 'bird', ['假密码放哪里好？', 'Where should it go?', '가짜 비밀번호는 어디에?', '偽パスワードはどこに置く？'], [
          ['drawer', ['没人碰的旧文件夹', 'An old folder nobody opens', '아무도 안 여는 옛 폴더', '誰も触らない古いフォルダー']],
          ['shop', ['网站首页', 'The home page', '웹사이트 첫 화면', 'サイトのトップページ']],
          ['cat', ['alice 天天用的桌面', 'The desktop alice uses daily', 'alice가 매일 쓰는 바탕화면', 'alice が毎日使うデスクトップ']],
        ], ['有人走动的地方，警报会响个没完。', 'Where people walk, the bell never stops.', '사람이 다니는 곳이면 경보가 끊이지 않습니다.', '人が通る場所だと、鳴りやみません。']),
        q('search', 'bird', ['浣熊进了屋，先翻什么？', 'The raccoon is inside.\nWhat does he look for first?', '너구리가 들어오면\n무엇부터 뒤질까요?', 'アライグマが中に入ったら、\nまず何を探す？'], [
          ['note', ['密码和钥匙', 'Passwords and keys', '비밀번호와 열쇠', 'パスワードと鍵']],
          ['book', ['字体和图片', 'Fonts and pictures', '글꼴과 그림', 'フォントと画像']],
          ['calendar', ['你的日历', 'Your calendar', '내 달력', 'カレンダー']],
        ], ['有了密码，他就能去下一家。', 'With a password he can move on to the next house.', '비밀번호가 있으면 옆집으로 갈 수 있습니다.', 'パスワードがあれば、次の家へ行けます。']),
        q('looks', 'coon', ['这张密码纸……\n什么样的我才会拿？', 'A password note…\nWhat kind would I take?', '비밀번호 쪽지라…\n어떤 걸 집어 갈까?', 'パスワードのメモか…\nどんなのなら持っていく？'], [
          ['bait', ['和真的一模一样', 'One that looks real', '진짜와 똑같은 것', '本物そっくりのもの']],
          ['bell', ['写着“这是陷阱”', 'One that says “trap”', '‘함정’이라고 적힌 것', '「わな」と書いてあるもの']],
          ['box', ['一张白纸', 'A blank one', '빈 종이', '白紙']],
        ], ['一看就假，他不会碰。', 'If it looks fake, he leaves it.', '가짜 티가 나면 건드리지 않습니다.', '偽物だと分かると、触りません。']),
        q('rang', 'cat', ['诱饵响了！\n会不会是误会？', 'The decoy rang!\nCould it be a mistake?', '미끼가 울렸어요!\n혹시 착각 아닐까요?', 'おとりが鳴った！\n何かの間違いでは？'], [
          ['coon', ['有人在翻东西，当真', 'Someone is searching, take it seriously', '누가 뒤지는 중, 진짜로 보기', '誰かが探っている。本物と考える']],
          ['rabbit', ['客人走错了，不管', 'A lost visitor, ignore it', '길 잃은 손님, 무시하기', '迷ったお客さん。放っておく']],
        ], ['客人走不到那里。', 'Visitors never get there.', '손님은 거기까지 갈 수 없습니다.', 'お客さんは、そこまで行けません。']),
      ],
      [
        q('url', 'bird', ['哪个网址，客人从来不会打开？', 'Which address does no visitor open?', '손님이 절대 열지 않는 주소는?', 'お客さんが絶対に開かない URL は？'], [
          ['', ['/.env', '/.env', '/.env', '/.env']],
          ['', ['/shop', '/shop', '/shop', '/shop']],
          ['', ['/about', '/about', '/about', '/about']],
        ], ['找密码的人才会去翻它。', 'Only password hunters look there.', '비밀번호를 찾는 사람만 열어 봅니다.', 'パスワードを探す人だけが開きます。'], mono),
        q('probe', 'rabbit', ['有人打开了那个假网址！\n我们被攻破了吗？', 'Someone opened the fake address!\nAre we hacked?', '누가 가짜 주소를 열었어요!\n뚫린 건가요?', '誰かが偽の URL を開いた！\n侵入されたの？'], [
          ['prints', ['没有，他还在街上试', 'No, he is still out on the street', '아니요, 아직 길에서 시도 중', 'いいえ。まだ外で試している']],
          ['bell', ['是的，马上关机', 'Yes, shut everything down', '네, 바로 끄기', 'はい。すぐ電源を切る']],
        ], ['用了假密码，才是进了屋。', 'He is inside once he uses a fake password.', '가짜 비밀번호를 쓰면 그때가 침입입니다.', '偽パスワードを使われたら、侵入です。']),
        q('fakekey', 'coon', ['这把假钥匙，\n能打开真的门吗？', 'Does this fake key\nopen a real door?', '이 가짜 열쇠로\n진짜 문이 열릴까?', 'この偽の鍵で、\n本物のドアは開くか？'], [
          ['bell', ['打不开，只会报警', 'No, it only rings the bell', '안 열리고 경보만 울림', '開かない。警報が鳴るだけ']],
          ['door-open', ['能打开', 'Yes, it does', '열림', '開く']],
        ], ['诱饵里没有一点真东西。', 'Nothing in a decoy is real.', '미끼 안에 진짜는 하나도 없습니다.', 'おとりの中に、本物は 1 つもありません。']),
        q('howmany', 'bird', ['放几份好？', 'How many should you place?', '몇 개나 놓을까요?', 'いくつ置くのがいい？'], [
          ['bait', ['他会翻的几处，各一份', 'One in each place he would search', '뒤질 만한 곳마다 하나씩', '探されそうな場所に 1 つずつ']],
          ['db', ['每个文件夹都放', 'One in every folder', '모든 폴더에 놓기', '全部のフォルダーに']],
          ['dice', ['只放一份，看运气', 'Just one, and hope', '하나만 놓고 운에 맡기기', '1 つだけ。あとは運任せ']],
        ], ['放太多，自己人会踩到。', 'Too many, and your own people step on them.', '너무 많으면 우리 편이 밟습니다.', '多すぎると、味方が踏みます。']),
        q('tell', 'bird', ['诱饵放好了，要告诉谁？', 'The decoys are out. Who should know?', '미끼를 놓았습니다. 누구에게 알릴까요?', 'おとりを置きました。誰に伝える？'], [
          ['cat', ['一起管服务器的同事', 'Colleagues who run the servers', '함께 서버를 관리하는 동료', '一緒に管理する同僚']],
          ['globe', ['发到网上', 'The whole internet', '인터넷에 올리기', 'ネットに載せる']],
          ['duck', ['每位客人', 'Every visitor', '모든 손님', 'お客さん全員']],
        ], ['自己人知道，就不会踩到。', 'Those who know don’t step on them.', '알고 있으면 밟지 않습니다.', '知っていれば、踏みません。']),
      ],
    ],
    boss: [
      q('b-alert', 'bird', ['哪条要马上看？', 'Which one needs you right now?', '바로 봐야 할 것은?', 'すぐ見るべきなのは？'], [
        ['', ['有人用了 host-01 的假密码', 'Someone used the fake password on host-01', '누가 host-01의 가짜 비밀번호를 씀', '誰かが host-01 の偽パスワードを使った']],
        ['', ['客人打开了首页', 'A visitor opened the home page', '손님이 첫 화면을 열었음', 'お客さんがトップページを開いた']],
        ['', ['搜索引擎来看网站', 'A search engine read the website', '검색 엔진이 웹사이트를 읽음', '検索エンジンがサイトを見た']],
      ], ['假密码只有一种来路：翻出来的。', 'There is one way to get a fake password: by searching.', '가짜 비밀번호를 얻는 길은 뒤지는 것뿐입니다.', '偽パスワードは、探り出すしか手に入りません。'], rows),
      q('b-inside4', 'cat', ['屋里的假密码被用了。\n他在哪？', 'The fake password from inside was used.\nWhere has he been?', '안에 둔 가짜 비밀번호가 쓰였어요.\n도둑은 어디에?', '中に置いた偽パスワードが使われた。\n彼はどこに？'], [
        ['drawer', ['已经进过屋了', 'Inside the house', '이미 집 안에 들어옴', 'もう家の中に入った']],
        ['prints', ['还没进门', 'Still outside', '아직 밖에 있음', 'まだ外にいる']],
      ], ['没进屋，就拿不到这张纸。', 'Without coming in, he could not have it.', '들어오지 않으면 가질 수 없는 쪽지입니다.', '入らなければ、手に入らないメモです。']),
      q('b-quiet', 'rabbit', ['诱饵三个月都没响，\n扔了吧？', 'No ring for three months.\nThrow the decoys away?', '석 달 동안 안 울렸어요.\n버릴까요?', '3 か月も鳴らないの。\n捨てる？'], [
        ['bait', ['留着，没响是好事', 'Keep them, quiet is good', '그대로 두기, 조용하면 좋은 것', '残す。鳴らないのは良いこと']],
        ['bin', ['没用，扔掉', 'Useless, throw them out', '쓸모없으니 버리기', '役に立たないので捨てる']],
        ['shop', ['挪到网站首页', 'Move them to the home page', '첫 화면으로 옮기기', 'トップページに移す']],
      ], ['它不费事，响一次就值了。', 'They cost nothing. One ring pays off.', '손이 안 가고, 한 번만 울려도 충분합니다.', '手間はかからず、一度鳴れば十分です。']),
      q('b-away', 'coon', ['哼，是诱饵！我跑了，\n你白忙一场！', 'Ha, a decoy! I’m off.\nAll your work for nothing!', '흥, 미끼였네! 난 간다.\n헛수고했지?', 'ちぇっ、おとりか！逃げるぜ。\nむだだったな！'], [
        ['prints', ['没白忙，留下脚印了', 'Not at all, you left footprints', '아니, 발자국이 남았어', 'むだじゃない。足跡が残った']],
        ['bin', ['真的白忙了', 'True, it was for nothing', '정말 헛수고였어', '本当にむだだった']],
      ], ['知道他从哪来，才知道堵哪个洞。', 'Now you know where he came from, and what to close.', '어디로 왔는지 알면 막을 곳도 압니다.', 'どこから来たか分かれば、ふさぐ場所も分かります。']),
    ],
  },
  {
    n: 5, place: 'tower', page: 'intrusions', card: 'crowd',
    name: ['抓人', 'Catch him', '도둑 잡기', '捕まえる'],
    learn: ['隔离、封锁、换密码、查记录，按这个顺序。', 'Isolate, block, change passwords, read the logs. In this order.', '격리, 차단, 비밀번호 변경, 기록 확인. 이 순서입니다.', '隔離、ブロック、パスワード変更、記録の確認。この順番です。'],
    use: ['真有人闯进来时，「{page}」会一步步告诉你怎么做。', 'If someone breaks in, {page} takes you through it step by step.', '누가 침입하면 “{page}”이(가) 단계별로 안내합니다.', '侵入されたら、「{page}」が 1 歩ずつ案内します。'],
    lessons: [
      [
        q('isolate', 'cat', ['警报！\n他在 host-01 里！第一步？', 'Alarm!\nHe is in host-01! What first?', '경보!\nhost-01에 있어요! 첫 단계는?', '警報！\nhost-01 の中だ！まず何を？'], [
          ['fence', ['把 host-01 隔开', 'Cut host-01 off', 'host-01 격리하기', 'host-01 を切り離す']],
          ['power', ['关机重启', 'Restart it', '다시 시작하기', '再起動する']],
          ['note', ['赶紧换密码', 'Change the passwords', '비밀번호 바꾸기', 'パスワードを変える']],
        ], ['先困住他，别让他去隔壁。', 'Trap him first, so he can’t go next door.', '먼저 가둬야 옆집으로 못 갑니다.', 'まず閉じ込めて、隣へ行かせません。']),
        q('whynotpw', 'bird', ['为什么不先换密码？', 'Why not change the passwords first?', '왜 비밀번호부터 바꾸면 안 될까요?', 'なぜ先にパスワードを変えないの？'], [
          ['magnifier', ['他还在里面，新的也看得到', 'He is still inside and sees the new ones', '아직 안에 있어 새것도 봄', 'まだ中にいて、新しいのも見える']],
          ['hourglass', ['换密码太费时间', 'It takes too long', '시간이 너무 걸려서', '時間がかかるから']],
          ['calendar', ['今天日子不好', 'It is a bad day for it', '날이 안 좋아서', '日が悪いから']],
        ], ['先拦人，再换锁。', 'Stop him first, then change the locks.', '먼저 막고, 그다음 자물쇠를 바꿉니다.', '先に止めて、鍵の交換はそのあとです。']),
        q('whynotboot', 'bird', ['那为什么不能重启？', 'And why not restart?', '그럼 왜 다시 시작하면 안 될까요?', 'では、なぜ再起動はだめ？'], [
          ['prints', ['一重启，痕迹就没了', 'A restart wipes his traces', '흔적이 사라져서', '跡が消えてしまうから']],
          ['power', ['太费电', 'It uses too much power', '전기를 많이 써서', '電気代がかかるから']],
          ['shop', ['网站会变丑', 'The website gets ugly', '웹사이트가 못생겨져서', 'サイトの見た目が崩れるから']],
        ], ['内存里的东西，断电就消失。', 'What is in memory is gone without power.', '메모리의 내용은 전원이 꺼지면 사라집니다.', 'メモリーの中身は、電源が切れると消えます。']),
        q('address', 'bird', ['假密码是从 198.51.100.44 用的。\n封哪个？', 'The fake password was used from\n198.51.100.44. Block which one?', '가짜 비밀번호를 쓴 주소는\n198.51.100.44. 무엇을 차단할까요?', '使ったのは 198.51.100.44。\nどれをブロックする？'], [
          ['', ['198.51.100.44', '198.51.100.44', '198.51.100.44', '198.51.100.44']],
          ['', ['198.51.100.41', '198.51.100.41', '198.51.100.41', '198.51.100.41']],
          ['', ['203.0.113.44', '203.0.113.44', '203.0.113.44', '203.0.113.44']],
        ], ['看完整个地址再封。', 'Read the whole address, then block.', '주소를 끝까지 보고 차단합니다.', 'アドレスを最後まで見てからブロックします。'], mono),
        q('wrongblock', 'rabbit', ['要是封错了呢？', 'What if you block the wrong one?', '잘못 차단하면요?', 'もし間違えてブロックしたら？'], [
          ['duck', ['客人进不来，赶紧撤回', 'A visitor is shut out, undo it', '손님이 못 들어오니 바로 풀기', 'お客さんが入れない。すぐ取り消す']],
          ['coon', ['浣熊会生气', 'The raccoon gets angry', '너구리가 화냄', 'アライグマが怒る']],
          ['bin', ['没事，少个客人', 'Fine, one visitor less', '괜찮음, 손님 한 명쯤', '平気。1 人減るだけ']],
        ], ['封锁可以撤回，看清更好。', 'A block can be undone. Looking twice is better.', '차단은 풀 수 있지만, 잘 보는 게 먼저입니다.', 'ブロックは取り消せます。よく見るのが一番です。']),
      ],
      [
        q('rotate', 'cat', ['他被封在外面了。\n接下来换什么？', 'He is shut out.\nWhat do you change next?', '이제 밖에서 막혔어요.\n다음엔 무엇을 바꿀까요?', '外に締め出した。\n次は何を変える？'], [
          ['note', ['他翻过的每个密码', 'Every password he may have seen', '도둑이 본 모든 비밀번호', '見られたパスワード全部']],
          ['door-shut', ['大门的颜色', 'The colour of the door', '문 색깔', 'ドアの色']],
          ['globe', ['网站的名字', 'The name of the website', '웹사이트 이름', 'サイトの名前']],
        ], ['抄走的密码不换，他还会再来。', 'If stolen passwords still work, he will be back.', '훔친 비밀번호를 안 바꾸면 다시 옵니다.', '盗まれたままだと、また来ます。']),
        q('logs', 'rabbit', ['这些记录看着心烦，\n删了吧？', 'These logs are depressing.\nDelete them?', '이 기록, 보기 싫은데\n지울까요?', 'この記録、見たくない。\n消していい？'], [
          ['prints', ['留着，要靠它查', 'Keep them, you need them', '남기기, 조사에 필요함', '残す。調べるのに要る']],
          ['bin', ['删掉，省地方', 'Delete them, save space', '지우고 공간 아끼기', '消して容量を空ける']],
        ], ['没有记录，就不知道他动过什么。', 'Without logs, nobody knows what he touched.', '기록이 없으면 무엇을 건드렸는지 모릅니다.', '記録がないと、何を触られたか分かりません。']),
        q('strikeback', 'bird', ['知道他的地址了。\n黑回去吗？', 'Now you have his address.\nHack him back?', '주소를 알아냈습니다.\n똑같이 해킹할까요?', 'アドレスが分かりました。\nやり返しますか？'], [
          ['mail', ['不，向服务商举报', 'No, report him to the provider', '아니요, 제공업체에 신고하기', 'いいえ。事業者に通報する']],
          ['glove', ['黑回去', 'Yes, hack back', '네, 되갚기', 'はい。やり返す']],
        ], ['那台多半也是受害者，反击还违法。', 'That machine is likely a victim too, and hacking back is illegal.', '그 컴퓨터도 피해자일 수 있고, 반격은 불법입니다.', 'その PC も被害者かもしれず、反撃は違法です。']),
        q('entry', 'bird', ['最后一件事：\n他从哪进来的？', 'One last thing:\nhow did he get in?', '마지막으로,\n어디로 들어왔을까요?', '最後に 1 つ。\nどこから入った？'], [
          ['magnifier', ['顺着脚印往回查', 'Follow the footprints back', '발자국을 거꾸로 따라가기', '足跡をたどって調べる']],
          ['dice', ['随便猜一个', 'Just guess', '아무거나 찍기', '適当に当てる']],
          ['hourglass', ['人走了，不重要', 'He is gone, never mind', '갔으니 상관없음', 'もういないから気にしない']],
        ], ['洞不补，下一个还会来。', 'If the hole stays, the next one comes in.', '구멍이 남으면 또 다른 도둑이 옵니다.', '穴が残れば、次の泥棒が来ます。']),
        q('order', 'bird', ['正确的顺序是？', 'What is the right order?', '올바른 순서는?', '正しい順番は？'], [
          ['', ['隔离 → 封锁 → 换密码 → 查记录', 'Isolate → block → passwords → logs', '격리 → 차단 → 비밀번호 → 기록', '隔離 → ブロック → パスワード → 記録']],
          ['', ['换密码 → 重启 → 封锁', 'Passwords → restart → block', '비밀번호 → 재시작 → 차단', 'パスワード → 再起動 → ブロック']],
          ['', ['删记录 → 重启 → 隔离', 'Delete logs → restart → isolate', '기록 삭제 → 재시작 → 격리', '記録を削除 → 再起動 → 隔離']],
        ], ['KYUU 的「入侵」页也是这个顺序。', 'The intrusion page of KYUU uses the same order.', 'KYUU의 침입 화면도 같은 순서입니다.', 'KYUU の侵入の画面も、同じ順番です。'], rows),
      ],
    ],
    boss: [
      q('b-two', 'coon', ['哈哈，host-02 我也进来了！', 'Haha, I’m in host-02 as well!', '하하, host-02에도 들어왔지!', 'ははは、host-02 にも入ったぞ！'], [
        ['fence', ['两台一起隔开', 'Cut both off', '두 대 모두 격리', '2 台とも切り離す']],
        ['server', ['只管 host-01', 'Only care about host-01', 'host-01만 처리', 'host-01 だけ対応する']],
        ['hourglass', ['看他还去哪', 'See where he goes next', '어디로 가는지 지켜보기', '次にどこへ行くか見る']],
      ], ['他到过哪，就隔哪。', 'Cut off every place he reached.', '다녀간 곳은 모두 격리합니다.', '彼が入った所は、すべて切り離します。']),
      q('b-crowd', 'coon', ['我混进客人里了，\n你认得出来吗？', 'I’m hiding among the visitors.\nCan you spot me?', '손님들 틈에 숨었어.\n찾을 수 있겠어?', 'お客さんに紛れたぞ。\n見分けられるか？'], [
        ['bait', ['谁用了假密码，就是谁', 'The one who used the fake password', '가짜 비밀번호를 쓴 사람', '偽パスワードを使った人']],
        ['dice', ['挑一个最像的', 'The one who looks like it', '가장 비슷한 사람', '一番それっぽい人']],
        ['duck', ['把客人全赶走', 'Throw everyone out', '손님을 모두 내보내기', 'お客さんを全員追い出す']],
      ], ['看证据，不靠猜。', 'Go by evidence, not by looks.', '추측이 아니라 증거로 찾습니다.', '勘ではなく、証拠で見つけます。']),
      q('b-ransom', 'coon', ['你的文件我锁了！\n给钱才还你！', 'I locked your files!\nPay to get them back!', '파일을 잠갔다!\n돈을 내면 돌려주지!', 'ファイルに鍵を掛けた！\n金を払えば返してやる！'], [
        ['box', ['不付，用备份恢复', 'No, restore the backup', '안 내고 백업으로 복구', '払わず、バックアップで戻す']],
        ['mail', ['马上付钱', 'Pay right away', '바로 돈 내기', 'すぐに払う']],
        ['bin', ['把电脑扔了', 'Throw the computer away', '컴퓨터 버리기', 'PC を捨てる']],
      ], ['付了钱也未必还你，备份才靠得住。', 'Paying guarantees nothing. A backup does.', '돈을 내도 보장이 없습니다. 백업이 답입니다.', '払っても戻る保証はありません。頼れるのはバックアップです。']),
      q('b-dawn', 'bird', ['天快亮了。\n以后怎么过夜？', 'Dawn is near.\nHow do we spend the next nights?', '곧 아침입니다.\n앞으로의 밤은 어떻게?', 'もうすぐ夜明けです。\nこれからの夜は？'], [
        ['stethoscope', ['天天体检，有事先响铃', 'Check daily, and let the bell ring', '매일 점검하고, 일이 생기면 알림', '毎日点検し、何かあれば鳴らす']],
        ['door-open', ['他不会再来了，开门睡', 'He is gone for good, leave it open', '다시 안 올 테니 문 열고 자기', 'もう来ないから、開けて寝る']],
        ['power', ['把服务器都关了', 'Turn all the servers off', '서버를 모두 끄기', 'サーバーを全部止める']],
      ], ['剩下的，交给 KYUU 盯着。', 'KYUU keeps watch from here.', '나머지는 KYUU가 지켜봅니다.', 'あとは KYUU が見張ります。']),
    ],
  },
];

// The night patrol: one visitor at the gate, let in or stopped. ok: a friend.
export const VISITORS = [
  { pic: 'cat', ok: true, t: ['管理员 alice，用自己的钥匙', 'alice, the administrator, with her own key', '관리자 alice, 본인 열쇠', '管理者の alice、自分の鍵で'] },
  { pic: 'duck', ok: true, t: ['客人来逛网站', 'A visitor browsing the website', '웹사이트를 보러 온 손님', 'サイトを見に来たお客さん'] },
  { pic: 'bird', ok: true, t: ['KYUU 来体检，只看不改', 'KYUU for the checkup, read-only', '점검하러 온 KYUU, 읽기 전용', '点検に来た KYUU、見るだけ'] },
  { pic: 'patch', ok: true, t: ['系统来装安全更新', 'The system installing security updates', '보안 업데이트를 설치하는 시스템', 'セキュリティ更新を入れるシステム'] },
  { pic: 'magnifier', ok: true, t: ['搜索引擎来看首页', 'A search engine reading the home page', '첫 화면을 읽는 검색 엔진', 'トップページを見る検索エンジン'] },
  { pic: 'rabbit', ok: true, t: ['店主兔子，手机上点了确认', 'The rabbit, confirmed on her phone', '가게 주인 토끼, 휴대폰으로 확인함', '店主のうさぎ、スマホで確認済み'] },
  { pic: 'box', ok: true, t: ['每晚的自动备份', 'The nightly backup', '매일 밤 자동 백업', '毎晩の自動バックアップ'] },
  { pic: 'shop', ok: true, t: ['客人从 443 号门进来', 'A visitor at door 443', '443번 문으로 온 손님', '443 番のドアから来たお客さん'] },
  { pic: 'duck', ok: true, t: ['客人忘了密码，正在重设', 'A visitor resetting a forgotten password', '비밀번호를 재설정하는 손님', 'パスワードを再設定中のお客さん'] },
  { pic: 'cat', ok: true, t: ['alice 输错一次密码，第二次对了', 'alice, one typo, then the right password', 'alice, 한 번 틀리고 두 번째에 맞음', 'alice、1 回間違えて 2 回目で成功'] },
  { pic: 'dice', t: ['一分钟试了 500 个密码', '500 passwords in one minute', '1분에 비밀번호 500번 시도', '1 分間に 500 回パスワードを試行'] },
  { pic: 'key-rusty', t: ['前外包，98 天没用的钥匙', 'An ex-contractor with a key idle for 98 days', '예전 외주, 98일 묵은 열쇠', '元外注先、98 日ぶりの鍵'] },
  { pic: 'bait', t: ['拿着假密码来登录', 'Logging in with the fake password', '가짜 비밀번호로 로그인', '偽パスワードでログイン'] },
  { pic: 'db', t: ['陌生人直接连数据库', 'A stranger connecting to the database', '낯선 사람이 데이터베이스에 직접 연결', '知らない人がデータベースに直接接続'] },
  { pic: 'prints', t: ['挨个推门，推了一千扇', 'Pushed a thousand doors, one by one', '문을 천 개째 밀어 보는 중', 'ドアを 1000 個、順番に押している'] },
  { pic: 'drawer', t: ['在找 /.env 这个网址', 'Looking for the address /.env', '/.env 주소를 찾는 중', '/.env という URL を探している'] },
  { pic: 'mail', t: ['“我是客服，把密码发我”', '“Support here, send me your password”', '“고객센터입니다. 비밀번호를 보내 주세요”', '「サポートです。パスワードを送って」'] },
  { pic: 'crack', t: ['冲着没更新的 Jenkins 来', 'Heading for the outdated Jenkins', '오래된 Jenkins를 노리는 중', '古い Jenkins を狙っている'] },
  { pic: 'crown', t: ['没人认识的新管理员', 'A new administrator nobody knows', '아무도 모르는 새 관리자', '誰も知らない新しい管理者'] },
  { pic: 'hourglass', t: ['临时账号，凌晨 3 点登录', 'A temporary account at 3 a.m.', '임시 계정, 새벽 3시 로그인', '一時アカウント、午前 3 時'] },
  { pic: 'bin', t: ['刚登录，就开始删记录', 'Just logged in, already deleting logs', '로그인하자마자 기록 삭제', 'ログイン直後に記録を削除'] },
  { pic: 'note', t: ['密码是 admin888', 'The password is admin888', '비밀번호가 admin888', 'パスワードは admin888'] },
  { pic: 'coon', t: ['“我路过，借个电脑挖矿”', '“Just passing. May I mine some coins?”', '“지나가던 길인데 채굴 좀 할게요”', '「通りすがりだけど、採掘させて」'] },
  { pic: 'key-gold', t: ['拿着发到群里的那把密钥', 'With the key that was posted in the chat', '단체방에 올라간 그 키', 'グループに流れたあの鍵で'] },
];

// The raccoon's tricks, to collect. Those of the bosses come first, in the order of the nights.
export const CARDS = [
  { id: 'crack', name: ['钻缝神偷', 'The Crack Slipper', '틈새 도둑', 'すき間泥棒'], tell: ['专挑没更新的软件', 'Picks software that was never updated', '업데이트 안 한 소프트웨어만 노림', '更新していないソフトを狙う'], beat: ['按体检结果更新', 'Update what the check lists', '점검 결과대로 업데이트', '点検の結果どおりに更新'] },
  { id: 'knock', name: ['敲门大盗', 'The Door Knocker', '문 두드리는 도둑', 'ノック泥棒'], tell: ['一夜之间试遍所有端口', 'Tries every port in one night', '하룻밤에 모든 포트를 시도', '一晩で全ポートを試す'], beat: ['只留客人要用的门', 'Keep only the doors visitors need', '손님이 쓰는 문만 남기기', 'お客さん用のドアだけ残す'] },
  { id: 'keyring', name: ['捡钥匙的', 'The Key Collector', '열쇠 수집가', '鍵拾い'], tell: ['用前同事的账号登录', 'Logs in as people who left', '떠난 직원의 계정으로 로그인', '去った人のアカウントで入る'], beat: ['人走，钥匙就收', 'When someone leaves, take the key', '사람이 떠나면 열쇠도 회수', '人が去ったら鍵も回収'] },
  { id: 'drawers', name: ['翻箱倒柜', 'The Drawer Digger', '서랍 뒤지기', '引き出し荒らし'], tell: ['进门先找密码文件', 'Goes straight for password files', '들어오면 비밀번호 파일부터 찾음', '入るとまずパスワードを探す'], beat: ['给他留一张假的', 'Leave him a fake one', '가짜를 하나 놓아두기', '偽物を置いておく'] },
  { id: 'crowd', name: ['混进人群', 'The Blender', '군중 속 도둑', '人混みの泥棒'], tell: ['一直换地址', 'Keeps changing his address', '계속 주소를 바꿈', 'アドレスを次々に変える'], beat: ['看证据，再封锁', 'Check the evidence, then block', '증거를 보고 차단', '証拠を見てからブロック'] },
  { id: 'dice', name: ['猜密码机', 'The Guess-o-Matic', '비밀번호 추측기', '当てずっぽうマシン'], tell: ['一分钟几百次登录失败', 'Hundreds of failed logins a minute', '1분에 로그인 실패 수백 번', '1 分に何百回もログイン失敗'], beat: ['只认密钥登录', 'Accept keys only', '키 로그인만 허용', '鍵でのログインだけにする'] },
  { id: 'phish', name: ['钓鱼信', 'The Phisher', '낚시 메일', '釣りメール'], tell: ['催你马上点链接', 'Rushes you to click a link', '링크를 빨리 누르라고 재촉', 'リンクを急いで押させる'], beat: ['自己打开官网核对', 'Open the real site yourself', '공식 사이트를 직접 열어 확인', '自分で公式サイトを開いて確認'] },
  { id: 'miner', name: ['偷电矿工', 'The Power Miner', '전기 도둑 광부', '電気泥棒'], tell: ['服务器突然又烫又慢', 'The server is suddenly hot and slow', '서버가 갑자기 뜨겁고 느려짐', 'サーバーが急に熱く、遅くなる'], beat: ['查哪个程序占满了电', 'Find the program using all the power', '자원을 다 쓰는 프로그램 찾기', '負荷の高いプログラムを探す'] },
  { id: 'ransom', name: ['文件绑匪', 'The File Napper', '파일 납치범', 'ファイル誘拐犯'], tell: ['文件打不开，只剩一封勒索信', 'Files won’t open, one note asks for money', '파일이 안 열리고 협박 편지만 남음', 'ファイルが開かず、脅迫状だけが残る'], beat: ['平时备份，试着恢复', 'Back up, and practise the restore', '평소에 백업하고 복구도 연습', '普段からバックアップし、復元も試す'] },
  { id: 'support', name: ['假客服', 'The Fake Helper', '가짜 고객센터', '偽サポート'], tell: ['主动来要你的密码', 'Asks for your password', '먼저 비밀번호를 물어봄', '向こうからパスワードを聞く'], beat: ['真客服不会要密码', 'Real support never asks', '진짜는 절대 묻지 않음', '本物は絶対に聞かない'] },
  { id: 'parcel', name: ['毒包裹', 'The Poisoned Parcel', '독이 든 소포', '毒入り小包'], tell: ['藏在你下载的软件包里', 'Hides in a package you download', '내려받은 패키지 속에 숨음', 'ダウンロードしたパッケージに潜む'], beat: ['锁住版本，晚几天再更新', 'Pin versions, update a few days later', '버전을 고정하고 며칠 뒤 업데이트', 'バージョンを固定し、数日待って更新'] },
  { id: 'master', name: ['一钥开百门', 'One Key, Many Doors', '열쇠 하나로 백 개의 문', '一本の鍵で百の扉'], tell: ['拿别处泄露的密码来试你家', 'Tries passwords leaked elsewhere', '다른 곳에서 샌 비밀번호를 시도', 'よそで漏れたパスワードを試す'], beat: ['每个网站换一个密码', 'Use a different password everywhere', '사이트마다 다른 비밀번호', 'サイトごとに別のパスワード'] },
];

// What the bird wears. x, y and size are shares of the picture of the bird, see stage.js.
export const HATS = [
  { id: 'nightcap', price: 30, name: ['睡帽', 'Nightcap', '수면 모자', 'ナイトキャップ'] },
  { id: 'wreath', price: 40, name: ['花环', 'Flower wreath', '화관', '花かんむり'] },
  { id: 'headphones', price: 60, name: ['耳机', 'Headphones', '헤드폰', 'ヘッドホン'] },
  { id: 'detective', price: 80, name: ['侦探帽', 'Detective hat', '탐정 모자', '探偵帽'] },
  { id: 'goggles', price: 100, name: ['飞行镜', 'Flying goggles', '비행 고글', '飛行ゴーグル'] },
  { id: 'helmet', price: 120, name: ['矿灯帽', 'Lamp helmet', '헤드램프 헬멧', 'ヘッドライト帽'] },
  { id: 'wizard', price: 160, name: ['巫师帽', 'Wizard hat', '마법사 모자', '魔法使いの帽子'] },
  { id: 'crown', price: 240, name: ['王冠', 'Crown', '왕관', '王冠'] },
];

// What the player takes into a boss fight.
export const TOOLS = [
  { id: 'torch', pic: 'lantern', name: ['提灯', 'Lantern', '등불', 'ランタン'], does: ['照掉一个错的答案，两次', 'Removes a wrong answer, twice', '오답 하나를 없앰, 두 번', '間違いを 1 つ消す。2 回'] },
  { id: 'bell', pic: 'bell', name: ['警铃', 'Bell', '경보 종', '警報ベル'], does: ['第一次答错不算', 'The first mistake is free', '첫 실수는 봐줌', '最初の間違いは数えない'] },
  { id: 'net', pic: 'net', name: ['大网', 'Net', '그물', '網'], does: ['连对 2 题，下一击加倍', 'Two in a row double the next hit', '2연속 정답이면 다음 공격 두 배', '2 連続正解で次の一撃が 2 倍'] },
];
