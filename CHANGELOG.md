# Changelog

<!-- One line per paragraph or item: GitHub's release notes break lines wherever this file does. -->

Что менялось для того, кто пользуется Sovereign, от версии к версии. Раздел версии сам попадает в её релиз на GitHub. Релизы до 0.5.130 лежат по первому адресу проекта: [github.com/sovereignbrains/Sovereign](https://github.com/sovereignbrains/Sovereign/releases).

## 0.6.60 — 08.12.2026

- Журнал: повторы сворачиваются только когда строка та же самая. Раньше в одну строку «×766» сливались подключения к разным адресам и портам, а время и текст оставались от первой. Теперь разные IP, серверы и сайты — разные строки, число повторов точное, а время у свёрнутой строки — последнего повтора. Счётчик блокировок и переключение DNS считают свёрнутые повторы каждый.
- Журнал больше не показывает служебное: каждый DNS-вопрос адаптера, перенаправления, обычные концы соединений («upload finished», «closed» без ошибки). Соединение, которое просто закрыл сайт или отменила программа, — не ошибка и не красное; жёлтым остаётся только то, что не ответило вовремя или не подключилось.
- Сайты в Журнале по имени, а не по адресу: если ядро узнало имя сайта (по TLS или QUIC), к подключению на IP подписывается домен, и строка называется им.
- Решения «В обход блокировок» и «Авто» по-русски: «youtube.com — напрямую: обрыв после рукопожатия — теперь через VPN · TUIC», «не открылся ни напрямую, ни через VPN», «NaiveProxy: не открыл соединение — «Авто» взял следующий сервер». Путь подписан одинаково везде: «напрямую», «через WARP», «через VPN · сервер».
- Ответ 403 от сайта больше не называется «сервер не принял ключ»: это «доступ запрещён», и он жёлтый, а не красный. «EOF» ищется словом, а не внутри других слов.
- Список Журнала больше не прыгает под рукой. Пока читаешь выше конца или выбрал строку, строки стоят на своих местах и только считают повторы, а новые встают снизу. Карточка выбранной строки всегда одной высоты, и её появление не сдвигает строки.
- Карточка строки по-русски: что случилось, с чем, сколько раз и с какого времени. Строка, как её записало ядро, — под «Подробнее». У сайта есть «Направить…»: напрямую, через VPN, через WARP или в блок одним правилом на «Маршрутах». Правый клик по строке даёт то же, плюс «Только такие» и «Показать сервер».
- Клавиши: ↑ и ↓ ходят по строкам (с Shift — выделяют), Ctrl+F и F3 — поиск, F8 и Shift+F8 — следующая и предыдущая проблема. Клик под последней строкой снимает выбор.
- Копирование: выбранная строка «×766» копирует все свои строки, а не одну. Когда включён фильтр или поиск, «Копировать» и «Сохранить» берут показанное (есть и «Сохранить весь журнал…»). Первая строка — дата: в самих строках только время.

## 0.6.59 — 06.12.2026

- Ядро sing-box 1.14.8. UDP через VPN больше не теряет пакеты, когда они идут пачкой (игры, звонки, видео по QUIC): очередь меряется байтами и сдерживает отправителя, а не выбрасывает лишнее. Фрагментация TLS работает и тогда, когда сервер просит повторить приветствие (HelloRetryRequest). Обычное закрытие соединения Hysteria 2 и TUIC больше не принимается за ошибку.
- Проверка «как официальный sing-box» пройдена на 1.14.8: первые пакеты всех восьми подключений (TLS, REALITY, Hysteria 2 с salamander и сменой портов, TUIC) совпадают с эталоном.

## 0.6.58 — 06.12.2026

- «Свой сервер» не входил на сервер со свежим OpenSSH (9 и новее, то есть почти на любой): ключ сервера снимался через ssh-keyscan из OpenSSH для Windows 9.5, а тот не умеет обмен ключами sntrup761, который такой сервер выбирает. Отпечаток не приходил, и вход падал с «сервер не ответил по ssh». Теперь ключ берёт сам ssh, ничего на сервере не пробуя.

## 0.6.57 — 06.12.2026

- «Свой сервер» переделан: теперь видно, что клиент делает, и до «Поставить» на сервере ничего не меняется. Наверху полоса из пяти шагов: Вход, Осмотр, Выбор, Установка, Итог.
- Вход. Когда сервер видим впервые, клиент показывает отпечаток его ключа и ждёт «Доверяю, войти»; дальше он принимает только этот ключ, а сменившийся показывает отдельно. Видно, какими ключами клиент входил. Если ни один не подошёл, можно один раз ввести пароль root: клиент положит на сервер свой ключ и дальше будет входить по нему. Пароль никуда не записывается, а вход по паролю на сервере остаётся как был.
- Осмотр. Система и архитектура, ядра, память и свободный диск, кто занимает порт 443 и где слушает SSH, стоят ли уже sing-box, firewall и packetlab, сколько обновлений ждёт система. Если поставить нельзя (вход не под root, не та система, порт 443 занят чужой программой), сказано, что именно мешает.
- Выбор. Протоколы включаются по одному: VLESS + REALITY, Hysteria2, AnyTLS + REALITY и Telegram MTProxy (ссылка tg:// для Telegram, в VPN не входит). Отдельно решаешь, что делать с сервером: обновить систему, закрыть лишние порты, ускорить TCP. У каждого пункта сказано, что он сделает и какие порты займёт. Если packetlab уже стоит, включено то, что стоит, а выключенный протокол будет убран.
- Установка. Каждый шаг виден со своим временем, рядом последние строки журнала сервера. «Остановить после шага» доводит текущий шаг и останавливается, «Весь журнал» открывает журнал установки (ключи из него вырезаны).
- Итог. Какие протоколы работают и на каких портах, что изменилось на сервере и сколько это заняло; для MTProxy — кнопка «Ссылка tg://».
- Если шаг не прошёл, видно, на каком шаге и почему. «Повторить» продолжает с того же места: что успело встать, остаётся. «Без Hysteria2» (или другого упавшего протокола) ставит остальное.

## 0.6.56 — 05.12.2026

- Блокировка теперь в одном месте. Реклама, трекеры, окна cookie и опасные сайты — это фильтры, и управляются они только в «Настройках», в карточке «Фильтры» (раньше «Блокировка»). Раньше их значки стояли ещё и в «Блоке» на «Маршрутах», и включать их можно было в двух местах.
- В «Блоке» на «Маршрутах» осталось только твоё: свои сайты, программы, сервисы и «Российские сайты», если они в блоке. «+» у «Блока» больше не предлагает фильтры. Под веткой одна строка: «ещё закрывают фильтры: …», сколько закрыто с подключения и ссылка «Настройки».
- «Не закрывать» переехал с «Маршрутов» в «Фильтры» и слился с «Пропущено… Вернуть»: одна строка с именами, новые первыми. Клик открывает список: выбранное снова закрывается, а пропущенное за последние минуты возвращается одним пунктом.

## 0.6.55 — 05.12.2026

- Ядро VPN теперь собирается тем же Go, что и официальный sing-box 1.14.7, — go1.26.11. Раньше сборка брала go1.27.0, без исправлений из 1.27.1–1.27.4.
- TUIC-подключение больше не отличается от официального sing-box по первому пакету: в TLS-приветствии Go 1.27 первыми шли подписи ML-DSA, которых у sing-box нет. Так же было у любого TLS без отпечатка браузера; подключения с отпечатком и Hysteria 2 это не затрагивало.
- Проверка «как официальный sing-box» теперь покрывает TUIC и Hysteria 2 со сменой портов: каждое подключение идёт целиком на один порт из диапазона ссылки.

## 0.6.54 — 05.12.2026

- «Серверы»: кнопка «Подробно» прячет и показывает. Раньше она меняла только цифру задержки, на 2 мс. Выключена — у сервера флаг, место и задержка в одну строку, а из сайтов только те, что не открываются; у способов только «Открытие». Включена — всё: адрес, хостер и провайдер, пометки всех сайтов, «Игры» и «Скорость», разброс ± и строка «Без VPN, для сравнения». Подсказка у кнопки и «?» страницы говорят, что где.
- Узкое окно больше не рвёт строки посреди фактов: «Ger…», «PFWeb / Solutions» и одинокие «±5 мс» и «замерить» ушли. Не помещается имя — сначала уходит город, потом пометки открывающихся сайтов. «Без VPN, для сравнения:» встаёт отдельной строкой, а цифры и «замерить» — под ней.
- Закреплённый способ без UDP говорит об этом и без «Подробно»: «не возит UDP: игры и звонки не идут».
- Страна называется по-русски по таблице самого клиента: на английской Windows рядом с «Франкфурт-на-Майне» стояло «Germany». В таблице 78 стран вместо 44.
- Ссылки «вернуть Авто», «включить», «подробнее» больше не обрезаются: на 400 точках было «вернуть Ав…».

## 0.6.53 — 05.12.2026

- Выключенный Shadowsocks через ShadowTLS больше не оставляет на «Серверах» отдельную карточку «ShadowTLS», которая никогда не отвечает, и не попадает в «Авто». Вместе с сервером уходит и его внутреннее звено.

## 0.6.52 — 05.12.2026

- «Серверы» в окне шириной 360 точек: ничего не обрезается. У сервера, который не отвечает, причина стоит красным под именем, а не повтором справа.
- Внутренние страницы: если имя страницы не помещается в заголовок, место ему уступают сначала стрелка обновления, потом «?»; слова подсказки уходят в подсказку к имени.
- С выключенным VPN список серверов больше не пересортировывается сам под курсором.

## 0.6.51 — 04.12.2026

- «Серверы», второй разбор страницы. Цифры с единицами не разрываются: «195 мс», «1,4 с», «12,3 Мбит/с». Задержка сервера в конце его строки, у свёрнутого — справа.
- Новая проверка не стирает страницу: прежние цифры остаются серыми, пока не придут новые, и список не прыгает от строки «Проверяю задержку…».
- Порядок серверов замирает после первого круга проверок и меняется только после проверки, которую запустил ты: список больше не перетасовывается под курсором.
- VPN выключен: строка с лампой и «включить», без пометок «сейчас», цифры бледные и со временем замера; «Авто» говорит, что выберет заново при включении. Замеры скорости переживают выключение.
- «Замерить» — по одному замеру за раз («Идёт другой замер — подожди»), чужой замер больше не стирает цифру. Подсказка честно говорит, сколько он съест трафика: около 100 МБ на каждые 100 Мбит/с.
- «Игры»: UDP поверх TCP так и называется, разброс и потери сказаны словами.
- Имя сервера — флаг, страна и город по-русски; где город не помещается, остаётся страна. Хостер называется один раз.
- Один вывод на сервер: «2 способа, оба работают · открытие от 350 мс», «работают 2 из 3, 1 с перебоями». Короткие ошибки — словами.
- Строка без VPN — со своей задержкой и своим замером скорости. Переписаны «?» страницы и подсказки колонок.

## 0.6.50 — 01.12.2026

- Ядро sing-box 1.14.7. DNS по TCP и TLS больше не зависает, если прежнее соединение умерло. Смена чужого сетевого интерфейса больше не рвёт сеть. REALITY при неудачной проверке сервера не держит рукопожатие. У Hysteria починен ритм Brutal.

## 0.6.49 — 28.11.2026

- Ядро sing-box 1.14.5. REALITY больше не срезает группу X25519MLKEM768 у отпечатка Chrome: приветствие совпадает с обычным TLS, как у самого sing-box. Починены гонки DNS и UDP, обфускация Hysteria и ассоциации Shadowsocks.

## 0.6.48 — 20.11.2026

- «Серверы»: способы внутри сервера идут по времени открытия, по колонке «Открытие». Раньше они стояли по другому замеру, которого на странице нет, и порядок цифр в колонке выглядел случайным.
- В колонке «Скорость» теперь только настоящий замер. Раньше там стояло, сколько программы прокачали через способ за последний час: 1,2 Мбит/с у быстрого Hysteria 2 читалось как его скорость. Эта цифра осталась в подсказке у «замерить».
- Пометка у способа больше не повторяет его имя: «Hysteria 2 · порты 20000-20100» вместо «Hysteria 2 · Hysteria2 · порты 20000-20100». Строка «Авто» вверху страницы говорит, какой сервер и способ выбраны и почему: «сервер лучший по замерам» или «другой сервер чуть быстрее, но разница мала».
- Шапка сервера, через который сейчас идёт трафик, не подсвечивается как кнопка, ведь щелчок по ней ничего не делает. Подсказка у неё осталась.
- Если навести на заголовки «Открытие», «Игры» и «Скорость», подсказка объяснит, что значит колонка.
- В «?» у заголовка «Серверов» описано, что на странице на самом деле: цвета точек, «сейчас» и «закреплён», колонки, кнопки в заголовке и как «Авто» меняет сервер. Раньше там был «Подробные замеры» внизу и «копировать имя» правым щелчком, а этого на странице давно нет.
- Shadowsocks через ShadowTLS в колонке «Игры» пишет «нет UDP»: этот способ UDP не возит. Раньше там было «нет», как будто проверка сломалась, и клиент зря повторял её.

## 0.6.47 — 20.11.2026

- «В обход блокировок»: Groq (groq.com, API нейросетей — не Grok от xAI) сам идёт через VPN, как ChatGPT, Claude и Grok. Российскому адресу он отвечает «доступ запрещён» (403), но соединение при этом открывается, и клиент считал, что сайт работает напрямую. Groq есть и в списке сервисов — его можно отправить другим путём.

## 0.6.46 — 20.11.2026

- «Маршруты», «В обход блокировок»: то, что закрыто у провайдера, называется «не открывается» — «Напрямую, а что не открывается — само через VPN», у «Напрямую» — «что не открывается — через VPN». Слово «закрыто» на этой странице осталось только у «Блока»: прежнее «заблокированное — через VPN» прямо под ним читалось так, будто рекламу пускают через VPN.

## 0.6.45 — 20.11.2026

- «Маршруты», «Подробно»: длинное имя в «сейчас закрыто:» укорачивается по точкам, а не посреди слова: «…data.microsoft.com» вместо «…gs-win.data.microsoft.com».

## 0.6.44 — 20.11.2026

- «Маршруты»: у «Рекламы» свой значок — красная плашка «AD». Прежний, щит с белой полосой, в мелком размере выглядел как знак «въезд запрещён» на конце ветки «Блок».

## 0.6.43 — 20.11.2026

- «Маршруты»: у последней ветки («Через VPN», а в режиме «В обход блокировок» — «Напрямую») теперь всегда есть «+». Так исключение добавляется сразу, например один российский сайт через VPN, когда остальные идут напрямую. Раньше у пустой ветки «+» не было, и такой сайт приходилось добавлять в другую ветку, а потом переносить.
- Подсказки на значках без ошибок: «Российские сайты — напрямую» вместо «Российские сайты идёт напрямую». Подсказка «Российских сайтов» говорит, что сайты и сервисы со своим путём идут по нему: Яндекс в «Через WARP» пойдёт через WARP.
- В «?» у заголовка «Маршрутов» сказано, какой список срабатывает, если сайт есть в двух: сначала вписанные тобой сайты, потом «Блок», потом сервисы, потом «Российские сайты», последними — программы.
- Поле «Куда пойдёт сайт?» отодвинуто от схемы, чтобы не читалось частью ветки «Через VPN», и выровнено по правому краю переключателя режима.

## 0.6.42 — 20.11.2026

- Поле «Куда пойдёт сайт?» на «Маршрутах» и поиск в «Журнале» больше не выглядят дырявыми, когда в них печатаешь. Раньше окно ввода ложилось поверх рамки, было ниже поля и другого оттенка. Теперь рамка остаётся целой, лупа на месте, ввод начинается после неё, а всё поле одного цвета.

## 0.6.41 — 20.11.2026

- «Маршруты»: правило по слову в имени сайта подписано по-человечески, «в имени: tracker», а не «~tracker». Изменять его можно как раньше: в поле так и остаётся «~tracker».
- В меню сайта, сервиса или программы на схеме пути идут в том же порядке, что и на схеме: сначала исключения, последним путь режима, куда идёт всё остальное. Раньше всегда было «Через VPN, Напрямую, WARP, Блок».

## 0.6.40 — 20.11.2026

- «Маршруты» при выключенном VPN: над схемой жёлтая строка «VPN выключен — всё напрямую» и ссылка «включить». Линии схемы бледные, вместо узла режима пустое кольцо: пока VPN выключен, ничего из схемы не действует. «Сейчас:» и счётчики блока в «Подробно» не показываются, точки не бегут, в подсказках у сайтов и программ сказано, что сейчас всё идёт напрямую.

## 0.6.39 — 20.11.2026

- «Маршруты»: режим теперь переключатель на два положения наверху: «Всё через VPN» и «В обход блокировок». Под ним одна строка о том, что значит включённый. Фраза «Всё идёт [через VPN ▾]» и её меню убраны: кнопку в ней принимали за заголовок.
- Схема стала стволом с ветками. Ствол серый: это весь трафик. От него к каждому пути, включая «всё остальное», идёт ветка его цвета со стрелкой у названия. Ветка «Блока» упирается в знак «въезд запрещён», как в метро.
- У кнопки «Подробно» свой значок: та же схема в миниатюре. Когда подробный вид включён, по веткам значка бегут точки цветов путей. По стволу схемы бегут белые точки, по ветке — когда этим путём только что что-то шло. Если в Windows выключены анимации, точки стоят на месте.
## 0.6.38 — 20.11.2026

- «Маршруты» → «Проверить» при выключенном VPN раньше отвечало «соединения не видно: заблокировано правилом», будто сайт закрыт. Теперь ответ такой: VPN выключен, всё идёт напрямую, а маршруты не действуют.
- Если WARP выключен, а в списке «Через WARP» что-то есть, схема больше не показывает его как работающий. У списка теперь жёлтая лампа, надпись «выключен: идут как всё остальное» и ссылка «включить». В подсказке каждого сервиса сказано, что он ждёт WARP.
- Подсказки на схеме: «Блок» ссылается на кнопку «Сайт сломался только что?» в «Настройках» под её настоящим именем. У «Через VPN» теперь есть объяснение. В режиме «В обход блокировок» у «Напрямую» и «Через VPN» сказано, что названное в них идёт без проверки.

## 0.6.37 — 20.11.2026

- Если подключение выключено, а сервер выбран «авто», карточка сервера внизу больше не показывает прошлый выбор с провайдером и задержкой, будто VPN уже работает. Теперь там «Авто» и «при включении выберет самый быстрый», а прошлый выбор есть в подсказке. Если сервер выбран вручную, при выключенном VPN его название серое.

## 0.6.36 — 20.11.2026

- «Кто обращается к закрытому»: если нажать программу, теперь видно, какие адреса ей закрыли, до десяти последних. Нажатие на адрес пропускает его. С 0.5.106 этот список терялся по дороге от ядра к окну, и в меню оставалось только «Показать файл в Проводнике».
- У svchost.exe (DNS самой Windows, спрашивает за все программы) больше нет пункта «Показать файл в Проводнике»: он открывал только System32.
- «Настройки» в узком окне больше не налезают сами на себя. Карточка «Закрыть от локальной сети» не режется: если не влезает, называется «Закрыть от локалки». «Других устройств не видно» не уходит под «+». Кнопка «Пропустить 3…» не ложится на «Сайт сломался только что?»: она короче, а если и так не влезает, встаёт строкой ниже.

## 0.6.35 — 19.11.2026

- Высота спирали показывает нагрузку. Когда трафика почти нет, вихрь низкий, над самой коробкой. На закачке он вырастает до верха витрины.
- Закрытая реклама теперь красный пакет. Он поднимается по спирали, его выбрасывает наружу, он вспыхивает и сгорает, разбрасывая угольки. Раньше это была искра на краю коробки. Одновременно в воздухе до шести пакетов, каждый живёт 1,2 с.
- Когда связь с сервером плохая, вихрь дрожит и рвётся. Плохой связью считаются потери, скачки пинга, недавние сбои и плохая локальная сеть. Данные берутся из последнего замера сервера, через который вы сейчас идёте.
- Если навести на коробку при включённом VPN, в подсказке видна текущая скорость: «↓ 2,4 МБ/с · ↑ 120 КБ/с».
- По правому клику на коробке открывается меню с пунктом «Кто обращается к закрытому…». Левый клик по-прежнему включает и выключает VPN.

## 0.6.34 — 19.11.2026

- Спираль в раскрытой коробке теперь сплетена из трёх светлых лент, а не нитей. Лента широкая там, где повёрнута к глазу, и тонкая и бледная на дальней стороне. Внутренние ленты закручены туже и вращаются быстрее, поэтому спираль похожа на вихрь, а не на пружину. Верх покачивается и рассыпается в пыль.
- Мелких стрелок и клеточек между пакетами больше нет: в окне они были в два-три пикселя и не читались. Пакеты стали заметными кометами с хвостом.
- Видно, куда идёт трафик. Отданное поднимается из коробки белыми кометами, полученное падает в неё янтарными, хвост всегда позади. Соотношение меняется плавно, за секунду. Когда трафика почти нет, вверх и вниз идёт поровну.

## 0.6.33 — 19.11.2026

- Выключение больше не стоит на месте после нажатия. Раньше окно ждало, пока служба полностью остановит ядро, и анимация начиналась с опозданием. Теперь витрина и значок в трее переходят в «выключено» сразу по нажатию. Если служба остановить не смогла, кнопка честно возвращается в «подключено» и показывает ошибку.
- Закрытие отзывается с первого кадра: спираль сразу уходит в коробку, свет гаснет, створки закрываются, коробка мягко садится на подставку. Раньше первые доли секунды почти ничего не двигалось.
- Осколки возвращаются раньше и садятся на место плавно, без удара. Пыль от них больше не появляется разом и не висит неподвижно в воздухе, пока осколки ещё не тронулись: она проявляется уже в полёте.
- Включение тоже отзывается сразу: трещина появляется в момент нажатия, без ожидания ответа службы.

## 0.6.32 — 19.11.2026

- Старого потока точек под кнопкой больше нет: синяя колонна под раскрытой коробкой спорила со спиралью и читалась как холодный неон. Трафик теперь показывает сама спираль: чем больше идёт через VPN, тем быстрее она крутится и тем больше светлых «пакетов» бежит по ней вверх. Без трафика она спокойная, почти пустая. Скорость меняется плавно, без рывков.
- Заблокированная реклама — короткая красная искра на переднем крае раскрытой коробки, с горстью угольков, гаснет за полсекунды. Каждая следующая вспыхивает в другом месте края; если реклама идёт пачкой, искры встают в очередь, а лишние пропускаются, чтобы край не горел без остановки. С выключенными анимациями Windows искр нет.
- Прямой трафик (мимо VPN) в витрине не показывается.
- Подсветка фона за кнопкой при подключённом VPN — тёплая, в цвет света коробки, вместо синей.

## 0.6.31 — 19.11.2026

- Свет в раскрытой коробке теперь действительно светится, а не лежит плоской жёлтой заливкой: вокруг линий спирали мягкий ореол, над коробкой тёплая дымка, и свет выходит из коробки на клапаны. Ядро у дна приглушено, чтобы не выгорало в белое.
- Под раскрытой коробкой больше нет светлой полосы. Её давали луч софита, обрезанный под коробкой, и «свет на полу», которого без постамента не на чем видеть. Луч теперь плавно сходит на нет, «пол» убран.

## 0.6.30 — 19.11.2026

- Спираль данных в витрине больше не появляется сразу целиком: она вырастает из коробки снизу вверх, на кончике идёт светлая искра, а при отключении спираль уходит обратно в коробку раньше, чем закрываются клапаны.
- Свет внутри коробки стал объёмным: тёплое ядро у дна, мягкое рассеяние к краям, едва заметные лучи из раскрытой коробки. Всё это медленно «дышит». Пыль в луче софита теперь лежит ровно, в три слоя глубины, без случайных скоплений.
- Точки трафика вокруг кнопки идут ровными дорожками с одной скоростью — поток, а не рой; ореол у них стал тише.
- Движения коробки получили вес: клапаны раскрываются как на пружине, чуть за край и обратно; коробка поднимается с разгона и после подъёма слегка покачивается. Закрывается всё по очереди: спираль, клапаны, затем коробка опускается.
- Наведение и нажатие стали плавными. При наведении стекло бликует сильнее, у раскрытой коробки ярче свет и чуть приподнимается сама коробка. При нажатии кнопка слегка проседает.
- При переподключении спираль замедляется и тускнеет, а когда VPN снова на месте, разгоняется обратно, без рывка.

## 0.6.29 — 19.11.2026

- Раскрытая коробка в витрине — теперь настоящая картинка, а не нарисованные створки: тёплый свет изнутри, рельеф картона, тень на клапанах. Её стенки подогнаны точно по закрытой коробке, поэтому при раскрытии ничего не прыгает: нарисованные створки взлетают и на последней трети пути плавно переходят в картинку, при закрытии — обратно. Свет софита ложится на неё так же, как на закрытую.

## 0.6.28 — 19.11.2026

- Кнопка подключения на главном экране стала витриной: коробка sing-box стоит на подставке под музейным стеклом. Щелчок по стеклу — оно трескается там, куда пришёлся удар; когда VPN подключился, стекло разлетается осколками, подставка уходит, коробка поднимается в свет софита, раскрывается, и из неё спиралью идёт поток данных. При отключении осколки слетаются обратно, стекло срастается, коробка закрывается и опускается на место. Ошибка подсвечивает стекло красным, остановленная служба приглушает всю витрину. С выключенными анимациями Windows каждое состояние показывается сразу, без движения.

## 0.6.27 — 18.11.2026

- Автоматический режим больше не помечает способы жёлтым «не открыл соединение — взял другой», когда виноват не способ. Раньше, если соединение не открыл ни один способ (сайт лежит, адрес закрыт), виноватыми записывались все — и на странице «Серверы» рядом с работающими способами появлялась ложная пометка, а они уходили в конец очереди. Теперь способ помечается только тогда, когда то же соединение открыл другой: тогда понятно, что неудача была за ним.

## 0.6.26 — 18.11.2026

- «Замерить» на странице «Серверы» перестал давать разброс от способа к способу. Раньше цифрой была лучшая секунда-три за один поток: всплеск и настроение одного соединения давали на той же линии от 122 до 329 Мбит/с. Теперь замер идёт тремя соединениями сразу, 8 секунд, а цифра — среднее за прогон после первой секунды данных (счёт от первого байта, так что долгое рукопожатие способу не засчитывается). Она немного ниже прежней, зато держится на месте: четыре заезда подряд на одной линии дали 239–314 Мбит/с.

## 0.6.25 — 18.11.2026

- «Замерить» на странице «Серверы» снова работает. Cloudflare перестал отдавать 100 МБ одним запросом (отвечал «HTTP 403»), и замер не выходил у всех серверов сразу. Теперь он читает его кусками по 40 МБ подряд, по одному соединению, те же 8 секунд; цифра считается как раньше.

## 0.6.24 — 18.11.2026

- В шапке карточки конфигураций между словом и числом больше нет точки: «КОНФИГУРАЦИИ 2».
- «+» там же стал чуть меньше, толще и всегда яркий; плашка при наведении и рамка фокуса — по его размеру (22 пикселя), а нажимается он по-прежнему на 28.

## 0.6.23 — 18.11.2026

- **The log's key is on the left, by «Сообщить о проблеме»**: both are about what went wrong, and the right side of the title bar keeps the routes, the settings and the window's own keys. While the main screen says something is wrong (the same words as its banner), the log's key is a window with an amber lamp, and its tip says what.
- **The configurations' card lights only where it leads**: the rows below the head are the link to the page and are lit under the pointer; the head, with its "+" and the keys it rolls out, is not part of that plate, so a click aimed at the "+" cannot land on the page. The "+" is a square of its own, lit when pointed at. The arrow at the row's end is gone — the lit plate says it is a link; the days' capsule stands on the line 20 at the edge.

## 0.6.22 — 18.11.2026

- **The configurations' card on the main screen, tidied**: the head is the label and a bare "+" after it. A click rolls four keys out of it — «Буфер», «QR-код», «Файл», «Сервер», each an icon and a word, their tips the full names — and the "+" turns into a cross; a key's click puts them away again. Where the label and the keys do not fit together, the label gives way; in the narrowest window the keys keep their icons alone.
- **The days left are one capsule, with the date behind it**: a lit dot, the days in words, filled by how much of a month is left — blue while there is plenty, amber from a week, red from three days, «закончилась» at none. Pointed at, it says the date it is paid to; for a server of one's own, or a subscription that gives no date, a click opens the calendar (a dashed «Указать дату» where nobody says). The line «Оплачено до…» under the name is gone.
- **«Подписка не обновилась» is in the card's head, on the right**, red with a dot, with the name of the one that failed — or «Подписки не обновились: N» for several; it hides while the keys are out. The row no longer grows for it.

## 0.6.21 — 18.11.2026

- **Microsoft Store apps are in the list of programs**: "Программа…" on the routing page, in "Из запущенных", offered ApplicationFrameHost for every Store (UWP) app — the window on the screen is its, and a rule on that name matches nothing. The app is listed under its own exe now (Безопасность Windows → SecHealthUI.exe, and the like). A Store app that is suspended, with only an empty frame left, is not offered at all.
- **Routing page, a calmer look**: the mode's pill is a plate with the chevron in a round knob of its own (it was an outline that read as a field to type in). The title bar's switches (the routing page's detail, the servers' full figures, auto) are lit as a pressed-in key when on, no longer a window with a lamp like the version's key beside them. The route check («Куда пойдёт сайт?») is no card with a dot and an icon any more: a search well and its «Проверить» on one line, the answer under them with a dot of its verdict.

- **Security, the control channel**: the channel between the tray and the service refuses remote clients and anyone but the tray or an administrator; before, any signed-in user, and any account over the network share, could open it.
- **Security, the kill switch**: the "local network allowed" list takes only local ranges (a `0.0.0.0/0` there used to open the closed network to the internet); the local network's name services (DNS over TLS on 853, mDNS, LLMNR) stay shut with the network closed; a lone leftover of the kill switch no longer counts as an armed one; the tray asks for the kill switch before the tunnel starts, and retries every 2 seconds.
- **Security, the updater**: it hashes the downloaded installer again right before the elevated launch, with the file held open meanwhile - nothing in the temp folder can be swapped in between the check and the click.
- **Security, the install**: the service looks for DLLs only in its own folder and System32. The installer takes the inherited rights off its folder (SYSTEM and administrators full, users read and run), so a folder picked outside Program Files is as closed as Program Files. The log folder in ProgramData is for SYSTEM and administrators only: the logs hold hosts and the core's errors.
- **Security, the servers test**: a test address that points inside the machine is refused.
- **The release build**: actions pinned to a commit, vcpkg and sing-box taken at a fixed commit, read-only tokens, and the signing key is in a job of its own that does not run the build.

## 0.6.20 — 15.11.2026

- **The routing page has two views**: the plain one is the scheme alone — the ways, what's on them, "Куда пойдёт сайт?". The detailed one adds the "сейчас: …" lines, the blocked counts and "Клиент решил сам". The key "Подробно" is in the title bar, by the cross; the choice is kept.
- **"Назад" from the log goes back to "Маршруты"** when the log was opened by a "ещё N" there, not round by the main screen.
- **The routing scheme's line is drawn better**: it runs on unbroken, and the branches come out from under it instead of painting a stretch of it in their colour. A branch that carries sites just now has dots on it, the others are quieter. The line's end has the same faint ring as its start.

## 0.6.19 — 15.11.2026

- **Two routing modes, not three**: "Напрямую" (everything directly, only what's chosen through the VPN) is gone. «В обход блокировок» does the same and also opens what Russia cuts, so a setting that was "Напрямую" opens as «в обход блокировок»; what's chosen through the VPN stays there.
- **"Сейчас:" lines are what really went**: on the routing page the sites under each way came from the log's lines, which counted the client's own probes and, in «в обход блокировок», the side that lost the race too, so one site could stand under both ways. They come from the core's connection tracker now: the last 10 minutes, the way the connection really took. Under "Заблокировано" the name is shown whole (cut at its start), not shortened to its site.
- **What goes through the VPN by itself is shown**: in «в обход блокировок» Telegram, TikTok, the AI services and the rest that a race can't judge go through the VPN without a rule; the "Через VPN" branch shows them as one quiet chip.
- **Services and programs set to "Напрямую" no longer hide in «в обход блокировок»**: they were drawn as idle, as if the mode sent them there anyway.
- **One cut teaches the whole hoster**: Russia slows or cuts Cloudflare whole, not site by site. After a cut or a slowdown on the direct way to a Cloudflare address, every Cloudflare address goes through the VPN for 6 hours on that network, instead of each site being cut once first. The page names it "все сайты Cloudflare" among what the client decided on its own.
## 0.6.18 — 14.11.2026

- **What the Russian sites' block cuts off is seen now**: before, with "Российские сайты" set to block, a Russian zone or a site from the Russian lists (funpay.com…) simply didn't open (ERR_NAME_NOT_RESOLVED), and nothing said why: the block's counts and "Сайт сломался только что?" knew only the ads' lists. Now the chip "Российские сайты" counts what it refused, the settings' "Блокировка" card is on while it blocks, and the names come in "Сайт сломался только что?" under a line of their own: one picked or all, they go straight to the site by a rule of their own. Not in "Кто обращается": these refusals are answered by the DNS itself, and which program asked isn't known for them.

## 0.6.17 — 14.11.2026

- **The Russian sites blocked no longer break the sign-in to Google**: google.ru isn't counted a Russian site. A Russian Google account signs in through accounts.google.ru (SetSID), and with "Российские сайты" set to block the sign-in to Google, and GitHub's "Sign in with Google", broke there. google.ru now goes where google.com goes; "почему не открывается сайт" no longer names it a Russian zone.

## 0.6.16 — 13.11.2026

- **Gemini sent its own way (through WARP, directly…) takes Google's sign-in with it**: google.com, googleapis.com, gstatic.com and googleusercontent.com go the same way. Before, Gemini went through WARP and the Google account through the VPN — one session from two addresses, and Google answered "Мы зарегистрировали подозрительный трафик". Not when Gemini is blocked, and not when Google itself is sent a way of its own.

## 0.6.15 — 13.11.2026

- **The lines "сейчас: …" on the "Маршруты" page name the site, not its host**: "datadoghq.com" instead of a cut "http-intake.logs.us5.data…", "gstatic.com" instead of "www.gstatic.com"; a site's hosts count once.
- **The field "Куда пойдёт сайт?" no longer cuts its hint** in a narrow window.

## 0.6.14 — 13.11.2026

**The "Маршруты" page says what its numbers and lines mean, and shows what goes where right now.**
- **Sites let through the block ("Сломалось только что?", "Заблокировано недавно") are one row under the block, "Не закрывать:"**, instead of grey address lines under "Через VPN" (one per press, hence the repeats). Each service appears once, by its name and logo (Microsoft, Google, Brave…); the full addresses are in the tip. A click on one: "Снова закрывать" puts its sites back under the block. Sites you had let through before are found and moved there on the first start.
- **Under each way a grey line "сейчас: ya.ru, vk.com, sberbank.ru и ещё 9"** — the sites that went that way in the last ten minutes, from the log ("сейчас закрыто: …" for the block). "ещё N" opens the log with only that way's sites, and "← Все записи" brings the rest back.
- **The block says "закрыто с подключения: N"**, and the tips of "Реклама", "Трекеры" and the others tell what their numbers are.
- **WARP says "поверх VPN, работает"** with a green dot, or "не отвечает" with an amber one, instead of naming the server it goes over.
- **The bottom way reads "Через VPN — всё остальное"**.
- **The route check is a field on the page**: "Куда пойдёт сайт?", the address typed in it, then "Проверить".
## 0.6.13 — 12.11.2026

- **The empty "Мои серверы" tab says it once**: "Своих серверов пока нет.", and under "Добавить свой VPS" what it needs and how a subscription from your own server moves there.
- **The "Мой сервер" switch reads as a hint, not a place**: "включи, если сервер твой" while it's off, "в «Моих серверах» · адрес" when it's on.

## 0.6.12 — 12.11.2026

**Subscriptions and your own servers are on two tabs of one page.** The page is now called "Подписки и серверы"; at its top a switch "Подписки · N | Мои серверы · M" shows either the subscriptions and configs, or the servers of your own (a VPS set up by Sovereign or marked as yours). Opening a configuration and coming back lands on its tab.
- **Ways to add are buttons with words, in their tab**, instead of the small icons in the title: "Из буфера", "QR-код" and "Из файла" under the subscriptions; "Добавить свой VPS" under your servers, with a line on what it needs (a clean Debian VPS and root login by an ssh key).
- **A configuration's page has a "Мой сервер" switch**: it moves the configuration to "Мои серверы" and back. It works for a subscription from your own server too — then Sovereign only checks the server over ssh and doesn't install over it, since its config comes from the link.
- **List lines say it plainly**: "2 сервера, 1 выкл. · обновлена сегодня в 19:20", "свой конфиг · 3 сервера", "выключена", "новая версия ждёт", "не обновилась".
- **The configuration's fields are "Откуда" and "Конфиг"** ("с твоими правками" or "без правок, как в подписке"), and the delete button says what it does: "Удалить подписку", "Удалить конфиг", or "Убрать из списка" for your own server, whose VPN stays on it.
- **The relay row is "Обновлять без VPN"**, short enough for its "?" not to overlap the words.

## 0.6.11 — 12.11.2026

**The Log page reads as events in plain words, not raw core lines.** Each row says what happened ("AnyTLS · Финляндия: не ответил вовремя", "youtube.com — через AnyTLS · Нидерланды", "mc.yandex.ru — заблокирован: реклама или слежка", "Нет сети", "VPN включён"), with a coloured dot for how it went and, under it, which server and what the core said. Repeats of the same event fold into one row with a "×N" count; the core's routine chatter (rule matches, DNS cache, sniffing) is hidden.
- **Filters: Всё, Проблемы, Серверы, Сайты**, each with how many kinds of event it holds, and a search box over the words and the raw lines.
- **A click on a row opens a card under the list** with the line exactly as the core wrote it and what can be done: copy it, show only events of that kind one by one with their times, or open the Servers page when the event is about a server.
- **Pause and copy stay on top; "⋯" holds the rest**: save to a file, how much the core writes, clear. Copying, saving and problem reports still use the raw lines.

## 0.6.10 — 12.11.2026

- **No more cut-off notes beside protocols on the Servers page.** The second subscription's ways no longer carry its name as a grey note ("REALITY · example.net", cut to "REALI…"): the server's card already says which server they lead to. A note now appears only when the provider named a way in words of its own.
- **The games column says "нет" when UDP doesn't get through**, instead of "не отвечает" cut to "не отве…".

## 0.6.9 — 12.11.2026

**Any server on the Servers page opens without switching to it.** A chevron at the right of a server's head opens its card to show its protocols and folds it again; the connection stays where it is. A click on the head itself still switches to that server, as before.

- **The site marks are the services' own logos in their own colours** — YouTube's red, Telegram's blue, Instagram's pink, ChatGPT's knot. Faded means the site doesn't answer through this server, faded and struck out in red means it answers but refuses this country.
- **A protocol that doesn't connect stays on its server's card.** Before, a way whose exit could not be looked up (AnyTLS + ECH failing) stood as a server of its own; now it joins the server the rest of its configuration reaches.

## 0.6.8 — 12.11.2026

**A server on the Servers page says where it is and whose it is.** Its head shows the flag, the country and the city, and under them the address, the hosting (by the address's reverse name, e.g. hostbrr.com) and the provider whose network it is in, with the latency on the right; the protocols are under it as before. A folded server keeps its ways' summary on a line of its own. The sites checked through a server are drawn as small YouTube, Telegram, ChatGPT and Instagram marks instead of the letters YT, TG, GPT and IG — green opens, red refuses, dim doesn't answer; the head's tip says it in words, with the address, hosting and provider.

## 0.6.7 — 11.11.2026

**One update button instead of two.** When a new version is out, the Sovereign card's «Проверить» becomes a white «Обновить» right in its head, next to «вышла 0.6.7, скачана». The wide bar under the card is gone, and the arrow in the window title no longer shows on the Settings page, where the card already says it; on the other pages it stays.

## 0.6.6 — 11.11.2026

**The Sovereign card has a «Проверить» button you can see.** The ↻ that showed only under the pointer is gone from it. «обновлений нет» now says when it was checked: «обновлений нет, проверено в 18:27» — the client looks for a new version every 12 hours, so a release can be out for hours before it asks.

## 0.6.5 — 11.11.2026

**«Пропустить последние N» no longer lets everything through with one click.** It opens a menu of the names closed in the last 2 minutes: pick one to let only it through, or «Пропустить все N». For 10 minutes after, the card shows «Пропущено в 9:40: 3 адреса» with «Вернуть», which closes them again and drops a rule left empty. Names a rule already lets through no longer come back into the list, so a second click doesn't make a second rule of them. Rules made by earlier clicks are on the Routing page.

- **The minute history starts where the counting did.** In the first hour the trace begins at its start time instead of a blank «час назад», and the head no longer repeats the number next to it: «за 12 минут» beside «7 закрыто».
- **The DNS menus open under their text**, not at the card's edge, and the DNS rows' colour marks sit beside their names.

## 0.6.4 — 11.11.2026

**Settings are instruments now.** Five cards instead of sections with headings: Kill switch, «Закрыть от локальной сети», Блокировка, Тонкая настройка and Sovereign. Each card's head has a lamp, the name and one line about what it does right now, e.g. «готов: закроет интернет, если VPN оборвётся». A card that needs attention says so with an amber or red edge and a white line in its head. The «?» and ↻ in a head show while you point at it.

- **The kill switch is under a lid while it's on.** The first click lifts the lid, a second click within 5 seconds turns it off; then the lid closes by itself. A kill switch that failed to start says why in its head.
- **Whether the computer is seen in the local network is said in that card's head**, and ↻ checks again. The amber «Виден в сети» banner is gone; the red one for the firewall stays. The add row counts the devices around: «Ещё 2 устройства в сети — вход закрыт».
- **Блокировка shows how many addresses were closed since start and the last hour by minutes.** The categories are chips with a dot. «Недавно» shows the latest closed names, and «Пропустить последние N» lets through everything closed in the last 2 minutes at once. The minute history lives in the tray, so it starts empty after the tray restarts.
- **Тонкая настройка's head shows what's set**: DNS, QUIC and IPv4. Sovereign's head shows the versions and the update state; «Проверить сейчас» became the ↻ in it.

## 0.6.3 — 11.11.2026

**Updates no longer depend on one GitHub account.** A release is a signed description (update.json): the version, the installer's size and sha256, where the installer is and where to ask for the next description. The client trusts the signature, not the address it came from. It asks GitHub and updates.packetlab.tech, and remembers addresses a release names, so a release can move the next update. The .sha256 file is still published for versions older than this one.

## 0.6.2 — 11.11.2026

**«Виден ли компьютер в сети» no longer warns while «Закрыть от локальной сети» is on.** With the VPN on, Sovereign's filters keep the local network away from file sharing and the other services, so the line says «закрыт фильтром Sovereign» in green; its tooltip names the services and reminds that without the VPN they're open to the network again. The firewall turned off is still shown in red. Switching «Закрыть от локальной сети» checks the line again at once.

## 0.6.1 — 11.11.2026

**No "Проверка" page any more: the client checks its protection by itself.** While you're connected it looks at what sites see and whether anything leaks past the VPN (DNS, WebRTC, IPv6): a few seconds after connecting, when the exit address changes (another server, or auto moved), and every half hour. Nothing is shown while all is fine. A problem is said once in a notification and stays on the main screen as a banner with its fix, e.g. «Утечка мимо VPN: IPv6 — включить Kill switch». The server card's tooltip says what was found and how long ago; its right-click menu checks again.

**With the kill switch off while connected, the main screen says so**: «Защита от утечек выключена — включить».

### Servers

- **"Замерить" no longer hangs.** A speed run said «меряю…» for good and measured nothing.
- **Every server can be measured**, not just the one in use, and a «Напрямую» row measures your line without the VPN. The figure grows while the run goes.

### Moved from the checks page

- **«Не открывается сайт?»** is a line on the Routing page.
- **Whether the computer is seen in the network** is a line in Settings, checked by itself after connecting. With the firewall off or letting everything in, a banner opens Windows Firewall. With sharing services answering, a banner offers to close the local network.

## 0.6.0 — 11.11.2026

**A new home.** The project lives at [github.com/sovereignbrains-usa/Sovereign](https://github.com/sovereignbrains-usa/Sovereign) now. Updates, the problem report and the installer's links all point here.

**If you have 0.5.x, install this one by hand once.** 0.5.130 and older look for updates at the old address and won't find this one. From 0.6.0 on, updates come in place as before. Your settings and configurations stay.

### Protection

- **The kill switch lets DHCP through to the local network only**, from the client's own port (68/546). Before, UDP to port 67/547 of any address was a way past the tunnel for any program, no admin rights needed. IPv6 neighbour discovery is let through under the kill switch too (before it worked only with the local network closed).
- **A closed local network lets DHCP in only from a server's port** (67/547). While the network is closed the router's DNS is shut for the core as well, so a "system" local DNS and the bootstrap one are encrypted instead.
- **A restarted service remembers the filters.** After a crash or an update, the service used to take the filters in place for the kill switch alone. The closed local network and the devices let into it were lost, and the next connection applied that, until the tray next sent them. Now the filters carry their settings, and the service reads them back.

### Routing

- **Addresses in rules are checked strictly.** A bad one (`999.1.1.1`, `10.0.0.0/33`, `1::2::3`) is left out instead of the whole config being refused. `1.2.3.4:443` and `[2001:db8::1]:443` lose the port.
- **The per-app rule comes after the blocks**: the local network, blocked programs, your sites, the lists, DNS over HTTPS. In "only these programs" mode, those programs go through the VPN itself.
- **The public DNS-over-HTTPS names are always closed while the block is on.** Your own DNS servers' names among them are resolved first through the local DNS. Before, your server `security.cloudflare-dns.com` opened all of `cloudflare-dns.com`.
- **A blocked program stays blocked even toward the local network**, and a program sent directly keeps QUIC.
- **A rule list the core can't read no longer leaves you without the VPN.** It is deleted and downloaded again, and left out if it fails a second time. The first download fetches the missing lists faster and shows how many have come in: «Списки правил скачиваются: N из M».

### Service and tray

- **The core's DLL is tried again at the start**, 5 times 2 s apart. One failed load used to mean no VPN, at boot or from the tray, until the service restarted.
- **One tray per computer, not per session.** A second user's tray used to turn off the first one's kill switch, replace its boot config and restart the box with its own config. Started in another session, it now says so instead.
- **Autostart follows the copy that's running.** A Run entry pointing to a moved or deleted folder started an old tray, or nothing, at every sign-in. Now it is rewritten.
- **The uninstaller cleans up every user signed in**: their autostart entry and its Task Manager mark go, not only those of the user who uninstalls. A value of the same name that belongs to another program stays.
