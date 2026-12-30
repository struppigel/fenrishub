"""Account advice for the {ACCOUNT_ADVICE} speech token.

After an infostealer infection the helper posts a "secure your accounts" reply.
Which accounts matter depends on what was installed on the infected PC, so the
software-specific sections of that reply are generated from the analysed log:
Addition's Installed Programs and Packages, FRST's browser extensions, and the
file paths of every other line (portable apps have no Installed Programs entry,
but they show up as processes, run keys, tasks and shortcuts).

The helper writes the frame of the reply (intro, the general advice, closing
words) as an ordinary speech with {ACCOUNT_ADVICE} where the sections go; the
analyzer fills it in on insert (applySpeechPlaceholders in shared.js) from the
`account_advice` that the analyzer views attach to the analysis when they serve it.
The log page's "copy secure accounts" button copies the whole filled speech
(views/speeches.py account_reply_for, fill_account_advice here).

The catalog is plain data. Each entry lists the apps that bring it up (entries
marked `always`, i.e. Google, come up in every log); an app
is found by its program / Store package name, its browser extension name or
Chromium extension ID, or a file path. Program patterns are anchored at the
start of the name where vendors use a fixed one, so a short name ("Signal",
"LINE") does not hit unrelated software. Keep the patterns plain alternations:
the test suite runs them as a deploy step.
"""
from dataclasses import dataclass, field

from . import regex_engine
from .log_types import ANALYZED_LOG_TYPES

ACCOUNT_ADVICE_TOKEN = '{ACCOUNT_ADVICE}'

# Lines whose name is a program, a Store package or a browser extension.
_PROGRAM_ENTRY_TYPES = ('installed_software', 'package')
_EXTENSION_ENTRY_TYPE = 'browser_extension'


@dataclass(frozen=True)
class App:
    """How one app is recognised. Patterns are case-insensitive regexes."""
    programs: str = ''      # Installed Programs name, Store package name or package folder name
    extensions: str = ''    # browser extension name, or its folder / .xpi name
    ids: tuple = ()         # Chromium extension IDs
    paths: str = ''         # the file path of any line


@dataclass(frozen=True)
class AdviceEntry:
    key: str
    # Markdown, bold like the rest of the reply. "{found}" becomes the names of
    # the apps found ("Crypto wallets (Exodus, MetaMask)").
    title: str
    text: str
    apps: dict = field(default_factory=dict)
    # Shown even when none of the apps is found: nearly everyone has the account.
    always: bool = False


def _bullets(*lines):
    return '\n'.join(f'* {line}' for line in lines)


# Meta Accounts Center steps shared by the Instagram and Facebook entries.
_META_ACCOUNTS_CENTER = (
    'In **Accounts Center** -> **Accounts**, make sure only your own Facebook and Instagram accounts are linked',
    "In **Accounts Center** -> **Personal details** -> **Contact info**, remove every email address and phone "
    "number that isn't yours",
    "In **Password and security** -> **Two-factor authentication**, select each account and remove every "
    "authentication app or security key that you didn't set up yourself",
    'In the same place, open **Additional methods** -> **Recovery codes** and get new codes. This makes the old '
    'codes invalid. Store the new ones somewhere safe',
)

_SIGN_OUT_GENERIC ='Use the option to sign out of all other sessions or devices, if there is one'

# Chromium IDs of common wallet extensions (Chrome Web Store).
_METAMASK_IDS = ('nkbihfbeogaeaoehlefnkodbefgpgknn', 'ejbalbakoplchlghecdalmeeeajnimhm')  # Chrome, Edge
_PHANTOM_IDS = ('bfnaelmomeimhlpmgjnjophhpkkoljpa',)
_COINBASE_WALLET_IDS = ('hnfanknocfeofbddgcijnmhnfnkdnaad',)
_TRUST_WALLET_IDS = ('egjidjbpglichdcondbcbdnbeeppgdph',)
_BINANCE_WALLET_IDS = ('fhbohimaelbohpjbbldcngcnapndodjp',)
_RONIN_IDS = ('fnjhmkhhmkbjkkabndcnnogagogbneec',)
_TRONLINK_IDS = ('ibnejdfjmmkpcnlpebklmnkoeoihofec',)
_RABBY_IDS = ('acmacodkjbdgmoleebolmdjonilkdbch',)
_OKX_IDS = ('mcohilncbfahbmgdjkbpemcciiolgcge',)
_KEPLR_IDS = ('dmkamcknogkgcdfhhbddcghachkejeap',)
_BITWARDEN_IDS = ('nngceckbapebfimnlniiiahkandclblb', 'jbkfoedolllekgbhcbcoahefnbanhhlh')  # Chrome, Edge
_LASTPASS_IDS = ('hdokiejnpimakedhajhdlcegeplioahd',)
_ONEPASSWORD_IDS = ('aeblfdkhhhdcdjpifhhbdiojplfjncoa',)
_AUTHENTICATOR_IDS = ('bhghoamapcdpbohphigoooaddinpkbai',)


CATALOG = (
    # ---- Accounts behind the browser and the OS ---------------------------
    AdviceEntry(
        key='google',
        title='**Google / Gmail**',
        always=True,
        apps={
            'Google Chrome': App(programs=r'^Google Chrome\b'),
            'Google Drive': App(programs=r'^Google Drive\b'),
            'Google Play Games': App(programs=r'^Google Play Games\b'),
            'Chrome Remote Desktop': App(programs=r'^Chrome Remote Desktop\b'),
        },
        text=_bullets(
            'Change your password and turn on 2-Step Verification: https://myaccount.google.com/security',
            'On the same page, under **How you sign in to Google**, make sure **Recovery phone** and **Recovery email** '
            "are yours, remove every passkey or security key you didn't create, and check **2-Step Verification** and "
            "**Authenticator** for phone numbers or authenticators that aren't yours",
            "Sign out every device you don't recognize: https://myaccount.google.com/device-activity. "
            'When in doubt, sign out the infected computer too',
            "Remove apps you don't recognize: https://myaccount.google.com/connections",
            'Check for malicious scripts, which can keep reading and deleting your emails after you change your password: '
            'open https://script.google.com and look in **My Projects** and **My Triggers**. If you never used Google '
            'Apps Script, both should be empty. Pay attention to projects named "Untitled project"',
            "For every project you didn't create: first open it, click **Deploy** -> **Manage deployments** and archive "
            'every deployment. Then delete its triggers in **My Triggers**, and finally remove the project in '
            '**My Projects**. Do this for each of your Google accounts',
            "Delete app passwords you didn't create: https://myaccount.google.com/apppasswords",
            'In Gmail, click the **gear icon** -> **See all settings** -> **Filters and Blocked Addresses**. Delete every '
            "filter you didn't create, especially filters that delete, archive or mark as read emails from Google, "
            'Facebook, Instagram, Samsung or your bank, and make sure none of these senders is blocked',
            "In **Forwarding and POP/IMAP**, remove any forwarding address you don't know, select **Disable forwarding** "
            'and click **Save Changes** at the bottom',
            "In **Accounts**, check **Send mail as** and **Grant access to your account** for anything you didn't set up",
            'Look in your **Trash** and **Spam** folders for security emails you never saw',
            'YouTube channels belong to the Google account: also check **YouTube Studio** -> **Settings** -> '
            "**Permissions** for people you didn't add",
        ),
    ),
    AdviceEntry(
        key='microsoft',
        title='**Microsoft account / Outlook / OneDrive**',
        apps={
            'OneDrive': App(programs=r'^Microsoft OneDrive\b'),
            'Microsoft 365': App(programs=r'^Microsoft (?:365|Office)\b'),
            'Outlook': App(programs=r'^(?:Microsoft )?Outlook\b|^Microsoft\.OutlookForWindows'),
            'Teams': App(programs=r'^Microsoft Teams\b|^MSTeams\b'),
            'Skype': App(programs=r'^Skype\b'),
            'Xbox': App(programs=r'^Xbox\b|^Microsoft\.GamingApp\b|^Microsoft\.XboxApp\b'),
            'Minecraft': App(programs=r'^Minecraft\b|^Microsoft\.4297127D64EC6\b'),
        },
        text=(
            'This is usually the account you use to sign in to Windows, Outlook and OneDrive. '
            'Xbox, Minecraft and Skype use it too.\n\n'
            + _bullets(
                'Change your password and check your security info: https://account.microsoft.com/security',
                'Sign out everywhere: open https://account.live.com/proofs/manage/additional, scroll down to '
                '**Sign out everywhere** and select **Sign out**. This can take up to 24 hours',
                "In Outlook.com, check **Settings** -> **Mail** -> **Forwarding** and **Rules** for anything you didn't create",
                "On https://onedrive.live.com, open **Shared** and stop sharing anything you didn't share yourself. "
                "Delete files you don't recognize, then empty the OneDrive **Recycle bin**",
            )
        ),
    ),
    AdviceEntry(
        key='apple',
        title='**Apple Account (iCloud)**',
        apps={
            'iCloud': App(programs=r'^iCloud\b|^AppleInc\.iCloud\b'),
            'iTunes': App(programs=r'^iTunes\b'),
            'Apple Devices': App(programs=r'^Apple Devices\b|^AppleInc\.AppleDevices\b'),
            'Apple Music': App(programs=r'^Apple Music\b|^AppleInc\.AppleMusicWin\b'),
            'Apple TV': App(programs=r'^Apple TV\b|^AppleInc\.AppleTVWin\b'),
        },
        text=_bullets(
            'Change your password and check your trusted phone numbers: https://account.apple.com -> **Sign-In and Security**',
            "In **Devices**, select every device you don't recognize and choose **Remove from Account**",
        ),
    ),
    AdviceEntry(
        key='samsung',
        title='**Samsung account**',
        apps={
            'Samsung Account': App(programs=r'^Samsung Account\b'),
            'Samsung Notes': App(programs=r'^Samsung Notes\b'),
            'Samsung Flow': App(programs=r'^Samsung Flow\b'),
            'Samsung Cloud': App(programs=r'^Samsung Cloud\b'),
            'Samsung Smart Switch': App(programs=r'^Samsung Smart Switch\b'),
            'Samsung Quick Share': App(programs=r'^Samsung Quick Share\b'),
            'Samsung Settings': App(programs=r'^Samsung Settings\b'),
            'Galaxy Buds': App(programs=r'^(?:Samsung )?Galaxy Buds\b'),
            # Publisher prefix of Samsung's Store packages ("SAMSUNGELECTRONICSCoLtd.SamsungNotes_...").
            'Samsung Store app': App(programs=r'^SAMSUNGELECTRONICSCo'),
        },
        text=_bullets(
            'Sign in at https://account.samsung.com (or on your phone: **Settings** -> tap your name at the top) '
            'and change your password',
            "Check the list of devices signed in to your Samsung account and remove every device that isn't yours",
            'Make sure the recovery email, phone number and two-step verification all belong to you',
        ),
    ),
    AdviceEntry(
        key='firefox',
        title='**Mozilla account (Firefox Sync)**',
        apps={'Firefox': App(programs=r'^Mozilla Firefox\b|^Firefox\b')},
        text=_bullets(
            'If you use Firefox Sync, change your password and turn on two-step authentication: '
            'https://accounts.firefox.com/settings',
            "In **Connected services**, sign out every device you don't recognize",
        ),
    ),
    AdviceEntry(
        key='opera',
        title='**Opera account**',
        apps={'Opera': App(programs=r'^Opera (?:GX )?Stable\b|^Opera GX\b|^Opera Browser\b')},
        text=_bullets(
            'If you use Opera sync, change your Opera account password',
            'Sign out all devices: open https://sync.opera.com/web/ and choose **Reset Passphrase**. This also deletes '
            'the synced data from Opera\'s servers; sign in to sync again on your own devices once the PC is clean',
        ),
    ),
    AdviceEntry(
        key='brave',
        title='**Brave Sync**',
        apps={'Brave': App(programs=r'^Brave\b')},
        text=_bullets(
            "If you use Brave Sync: **Settings** -> **Sync** -> **Manage your synced devices** and remove the infected "
            "PC and every device you don't recognize. Or delete the sync chain (**Delete Sync Account**) and create a "
            'new one once the PC is clean',
        ),
    ),
    AdviceEntry(
        key='vivaldi',
        title='**Vivaldi account**',
        apps={'Vivaldi': App(programs=r'^Vivaldi\b')},
        text=_bullets(
            'If you use Vivaldi Sync, change your Vivaldi account password and the sync encryption password',
        ),
    ),
    AdviceEntry(
        key='yandex',
        title='**Yandex ID**',
        apps={'Yandex Browser': App(programs=r'^Yandex\b')},
        text=_bullets(
            'Change your Yandex ID password, turn on 2FA and sign out on all devices: https://id.yandex.com/security',
        ),
    ),
    AdviceEntry(
        key='proton',
        title='**Proton account**',
        apps={
            'Proton Mail': App(programs=r'^Proton Mail\b|^ProtonMail\b'),
            'Proton Drive': App(programs=r'^Proton Drive\b'),
            'Proton Pass': App(programs=r'^Proton Pass\b', extensions=r'^Proton Pass\b'),
            'Proton VPN': App(programs=r'^Proton ?VPN\b'),
        },
        text=_bullets(
            'Change your password and turn on two-factor authentication: https://account.proton.me',
            '**Settings** -> **All settings** -> **Security and privacy** -> **Session management** -> '
            '**Revoke all other sessions**',
            'Proton Mail: check **Settings** -> **Filters** and auto-forwarding for anything you didn\'t set up',
        ),
    ),

    # ---- Password managers and authenticators -----------------------------
    AdviceEntry(
        key='password_manager',
        title='**Password manager ({found})**',
        apps={
            'Bitwarden': App(programs=r'^Bitwarden\b', extensions=r'^Bitwarden\b', ids=_BITWARDEN_IDS),
            '1Password': App(programs=r'^1Password\b', extensions=r'^1Password\b', ids=_ONEPASSWORD_IDS),
            'LastPass': App(programs=r'^LastPass\b', extensions=r'^LastPass\b', ids=_LASTPASS_IDS),
            'Dashlane': App(programs=r'^Dashlane\b', extensions=r'^Dashlane\b'),
            'NordPass': App(programs=r'^NordPass\b', extensions=r'^NordPass\b'),
            'Keeper': App(programs=r'^Keeper\b', extensions=r'^Keeper\b'),
            'RoboForm': App(programs=r'^RoboForm\b', extensions=r'^RoboForm\b'),
            'Enpass': App(programs=r'^Enpass\b', extensions=r'^Enpass\b'),
            'Norton Password Manager': App(extensions=r'^Norton Password Manager\b'),
            'Kaspersky Password Manager': App(programs=r'^Kaspersky Password Manager\b',
                                              extensions=r'^Kaspersky Password Manager\b'),
            'McAfee True Key': App(programs=r'^(?:McAfee )?True Key\b', extensions=r'^True Key\b'),
            'Avira Password Manager': App(programs=r'^Avira Password Manager\b',
                                          extensions=r'^Avira Password Manager\b'),
            'Zoho Vault': App(extensions=r'^Zoho Vault\b'),
            'Sticky Password': App(programs=r'^Sticky Password\b', extensions=r'^Sticky Password\b'),
        },
        text=_bullets(
            'If you typed your master password or had the vault unlocked on the infected PC, change the master '
            'password and sign out all other sessions and devices in the vault settings',
            'Then change the passwords stored in it, starting with the most important ones',
            'Turn on two-step login for the password manager itself, with an authenticator app or a security key',
        ),
    ),
    AdviceEntry(
        key='keepass',
        title='**KeePass ({found})**',
        apps={
            'KeePass': App(programs=r'^KeePass\b', paths=r'\\KeePass\.exe$'),
            'KeePassXC': App(programs=r'^KeePassXC\b', paths=r'\\KeePassXC\.exe$'),
            'KeeWeb': App(programs=r'^KeeWeb\b', paths=r'\\KeeWeb\.exe$'),
        },
        text=_bullets(
            'The database file and the master password (typed on the infected PC) may both be stolen. '
            'Change the master password and replace the key file if you use one',
            "Changing the master password doesn't protect the stolen copy: change the passwords stored in it, "
            'starting with the most important ones',
        ),
    ),
    AdviceEntry(
        key='authenticator',
        title='**Authenticator on the PC ({found})**',
        apps={
            'Authy Desktop': App(programs=r'^Authy\b'),
            'WinAuth': App(programs=r'^WinAuth\b', paths=r'\\WinAuth\.exe$'),
            '2FAS': App(extensions=r'^2FAS\b'),
            'Authenticator extension': App(extensions=r'^Authenticator$', ids=_AUTHENTICATOR_IDS),
        },
        text=_bullets(
            'Your 2-step verification codes were generated on the infected PC, so the attackers may have them '
            'as well as your passwords',
            'For every account in it: turn 2-step verification off and on again so that a new secret is created, '
            'and add it to an authenticator app on your phone',
        ),
    ),
    AdviceEntry(
        key='steam_authenticator',
        title='**Steam Desktop Authenticator**',
        apps={
            'Steam Desktop Authenticator': App(
                programs=r'^Steam Desktop Authenticator\b',
                paths=r'\\Steam ?Desktop ?Authenticator\.exe$|\\maFiles\\',
            ),
        },
        text=_bullets(
            'Its maFiles let the attackers create Steam Guard codes and confirm trades as you',
            'Remove the authenticator from your account and set up Steam Guard again in the **Steam Mobile app** '
            'on your phone. Don\'t keep maFiles on the PC',
        ),
    ),

    # ---- Crypto ------------------------------------------------------------
    AdviceEntry(
        key='crypto',
        title='**Crypto wallets ({found})**',
        apps={
            'Exodus': App(programs=r'^Exodus\b', extensions=r'^Exodus Web3 Wallet\b',
                          ids=('aholpfdialjgjfhomihkjbmgjidlcdno',), paths=r'\\exodus\\Exodus\.exe$'),
            'Electrum': App(programs=r'^Electrum\b', paths=r'\\electrum[^\\]*\.exe$'),
            'Atomic Wallet': App(programs=r'^Atomic Wallet\b', paths=r'\\Atomic Wallet\.exe$'),
            'Coinomi': App(programs=r'^Coinomi\b'),
            'Guarda': App(programs=r'^Guarda\b', extensions=r'^Guarda\b'),
            'Jaxx': App(programs=r'^Jaxx\b'),
            'Bitcoin Core': App(programs=r'^Bitcoin Core\b', paths=r'\\bitcoin-qt\.exe$'),
            'Litecoin Core': App(programs=r'^Litecoin Core\b'),
            'Dogecoin Core': App(programs=r'^Dogecoin Core\b'),
            'Wasabi': App(programs=r'^Wasabi Wallet\b'),
            'Sparrow': App(programs=r'^Sparrow\b'),
            'Monero': App(programs=r'^Monero\b'),
            'Daedalus': App(programs=r'^Daedalus\b'),
            'MetaMask': App(extensions=r'^MetaMask\b|^webextension@metamask\.io', ids=_METAMASK_IDS),
            'Phantom': App(extensions=r'^Phantom$', ids=_PHANTOM_IDS),
            'Coinbase Wallet': App(extensions=r'^Coinbase Wallet\b', ids=_COINBASE_WALLET_IDS),
            'Trust Wallet': App(extensions=r'^Trust Wallet\b', ids=_TRUST_WALLET_IDS),
            'Binance Wallet': App(extensions=r'^Binance (?:Chain |Web3 )?Wallet\b', ids=_BINANCE_WALLET_IDS),
            'Rabby': App(programs=r'^Rabby\b', extensions=r'^Rabby\b', ids=_RABBY_IDS),
            'Ronin': App(extensions=r'^Ronin Wallet\b', ids=_RONIN_IDS),
            'TronLink': App(extensions=r'^TronLink\b', ids=_TRONLINK_IDS),
            'OKX Wallet': App(extensions=r'^OKX (?:Web3 )?Wallet\b', ids=_OKX_IDS),
            'Keplr': App(extensions=r'^Keplr\b', ids=_KEPLR_IDS),
            'Solflare': App(extensions=r'^Solflare\b'),
            'Backpack': App(extensions=r'^Backpack\b'),
            'Coin98': App(extensions=r'^Coin98\b'),
            'Yoroi': App(extensions=r'^Yoroi\b'),
            'Nami': App(extensions=r'^Nami$'),
            'Bitget Wallet': App(extensions=r'^Bitget Wallet\b'),
            'Argent': App(extensions=r'^Argent X\b'),
            'Braavos': App(extensions=r'^Braavos\b'),
            'Petra': App(extensions=r'^Petra Aptos Wallet\b|^Petra Wallet\b'),
            'Sui Wallet': App(extensions=r'^Sui Wallet\b|^Slush\b'),
        },
        text=_bullets(
            'Assume that the seed phrase and the private keys were stolen. A new password does not help',
            'Create a **new** wallet with a new seed phrase on a clean device and move your funds there as soon as possible',
            'Revoke token approvals you gave from the old wallet, e.g. on https://revoke.cash',
        ),
    ),
    AdviceEntry(
        key='hardware_wallet',
        title='**Hardware wallet ({found})**',
        apps={
            'Ledger Live': App(programs=r'^Ledger Live\b'),
            'Trezor Suite': App(programs=r'^Trezor Suite\b'),
        },
        text=_bullets(
            'The seed phrase stays on the device, so your funds are safe unless you ever typed the recovery phrase '
            'on this PC or kept it in a file, photo or password manager. If you did, set up the device with a new '
            'seed and move your funds',
            'Never enter your recovery phrase on the PC. Messages that ask for it "to secure your wallet" are scams',
        ),
    ),

    # ---- Messengers and social media ----------------------------------------
    AdviceEntry(
        key='discord',
        title='**Discord**',
        apps={
            'Discord': App(programs=r'^Discord\b', paths=r'\\Discord(?:PTB|Canary)?\\Update\.exe$|\\Discord(?:PTB|Canary)?\\app-[^\\]*\\Discord[^\\]*\.exe$'),
            'BetterDiscord': App(programs=r'^BetterDiscord\b'),
            'Vencord': App(programs=r'^Vencord\b'),
        },
        text=_bullets(
            'Change your password and turn on 2FA in **User Settings** -> **My Account**',
            '**User Settings** -> **Devices**: log out all other devices',
            "**User Settings** -> **Authorized Apps**: remove anything you don't recognize",
            'Stolen Discord accounts are often used to send malware to friends. Warn your friends not to open '
            'files or links that "you" sent them',
        ),
    ),
    AdviceEntry(
        key='telegram',
        title='**Telegram**',
        apps={
            'Telegram': App(programs=r'^Telegram\b|^TelegramMessengerLLP\b', paths=r'\\Telegram\.exe$'),
            'AyuGram': App(programs=r'^AyuGram\b', paths=r'\\AyuGram\.exe$'),
            'Kotatogram': App(programs=r'^Kotatogram\b'),
            '64Gram': App(programs=r'^64Gram\b'),
        },
        text=_bullets(
            'A stolen Telegram Desktop folder gives full access without a login code',
            'On your phone: **Settings** -> **Devices** -> **Terminate All Other Sessions**',
            '**Settings** -> **Privacy and Security** -> **Two-Step Verification**: set a password',
        ),
    ),
    AdviceEntry(
        key='whatsapp',
        title='**WhatsApp**',
        apps={'WhatsApp': App(programs=r'^WhatsApp\b|^5319275A\.WhatsAppDesktop')},
        text=_bullets(
            "On your phone, **Settings** -> **Linked devices**: log out every device you don't recognize",
            '**Settings** -> **Account** -> **Two-step verification**: turn it on',
        ),
    ),
    AdviceEntry(
        key='signal',
        title='**Signal**',
        apps={'Signal': App(programs=r'^Signal(?: \d|$)|^Signal Desktop\b', paths=r'\\signal-desktop\\Signal\.exe$')},
        text=_bullets(
            'On your phone, **Settings** -> **Linked devices**: unlink the PC and anything you don\'t recognize. '
            'Link the PC again once it is clean',
        ),
    ),
    AdviceEntry(
        key='viber',
        title='**Viber**',
        apps={'Viber': App(programs=r'^Viber\b')},
        text=_bullets(
            'On your phone, **Settings** -> **Account** -> **Desktop and tablets**: select the PC and every device '
            "you don't recognize and choose **Deactivate**",
        ),
    ),
    AdviceEntry(
        key='line',
        title='**{found}**',
        apps={
            'LINE': App(programs=r'^LINE$'),
            'WeChat': App(programs=r'^WeChat\b|^Weixin\b'),
            'KakaoTalk': App(programs=r'^KakaoTalk\b'),
        },
        text=_bullets(
            'In the phone app, log out of the PC version and check the list of logged-in devices',
            'Change your password if the account has one',
        ),
    ),
    AdviceEntry(
        key='other_messengers',
        title='**{found}**',
        apps={
            'Element': App(programs=r'^Element$|^Element \d'),
            'Session': App(programs=r'^Session$|^Session \d'),
            'Threema': App(programs=r'^Threema\b'),
            'Wire': App(programs=r'^Wire$|^Wire \d'),
        },
        text=_bullets(
            "Remove the PC from the account's devices or sessions in the phone app",
            'Element: also create a new **Security Key** (recovery key) in **Settings** -> **Security & Privacy**',
        ),
    ),
    AdviceEntry(
        key='zoom',
        title='**{found}**',
        apps={
            'Zoom': App(programs=r'^Zoom(?: Workplace| Meetings)?\b'),
            'Webex': App(programs=r'^(?:Cisco )?Webex\b'),
        },
        text=_bullets(
            'Change your password and turn on 2-step verification in the web portal',
            "Zoom: **Profile** -> **Where you're logged in** -> **Sign me out of all sessions**",
        ),
    ),
    AdviceEntry(
        key='slack',
        title='**Slack**',
        apps={'Slack': App(programs=r'^Slack\b|^91750D7E\.Slack\b')},
        text=_bullets(
            'Change your password and turn on two-factor authentication in your account settings',
            'Use **Sign out all other sessions** in your account settings',
            'For a work Slack, tell the workspace admin that your PC was infected',
        ),
    ),
    AdviceEntry(
        key='instagram',
        title='**Instagram**',
        apps={'Instagram': App(programs=r'^Instagram\b|^Facebook\.Instagram')},
        text=_bullets(
            'In the app, go to **Profile** -> **☰** -> **Accounts Center** -> **Password and security** (in a '
            'browser: https://accountscenter.facebook.com). Change your password and turn on **Two-factor authentication**',
            "In **Where you're logged in**, select your account, tap **Select devices to log out** and log out every "
            "device that isn't your current phone",
            *_META_ACCOUNTS_CENTER,
        ),
    ),
    AdviceEntry(
        key='facebook',
        title='**Facebook / Messenger**',
        apps={
            'Facebook': App(programs=r'^Facebook$|^Facebook \d|^Facebook\.Facebook'),
            'Messenger': App(programs=r'^Messenger\b|^FACEBOOK\.317180B0BB486'),
        },
        text=_bullets(
            'In the app, go to **Menu (☰)** -> **Settings & privacy** -> **Accounts Center** -> **Password and '
            'security** (in a browser: https://accountscenter.facebook.com). Change your password and turn on '
            '**Two-factor authentication**',
            "In **Where you're logged in**, select your account, tap **Select devices to log out** and log out every "
            "device that isn't your current phone",
            *_META_ACCOUNTS_CENTER,
            'Tell your friends that scam messages sent from your account (e.g. fake MrBeast giveaways) did not come '
            'from you and that they should not click the links or pictures. Anyone who did should check their own accounts',
            'If you manage Facebook pages or ad accounts, check **Business settings** -> **People** for people you didn\'t add',
        ),
    ),
    AdviceEntry(
        key='linkedin',
        title='**LinkedIn**',
        apps={'LinkedIn': App(programs=r'^LinkedIn\b|^7EE7776C\.LinkedInforWindows')},
        text=_bullets(
            'Click **Me** -> **Settings & Privacy** -> **Sign in & security**',
            '**Change password** and tick **Require all devices to sign in with new password**',
            "**Where you're signed in**: sign out of all other sessions",
            'Turn on **Two-step verification** and check that the email addresses and phone numbers are yours',
            "If you can't sign in anymore, use **Forgot password** with your email address once your email account "
            'is secured. If that fails, contact LinkedIn Help and report the account as hacked',
        ),
    ),
    AdviceEntry(
        key='tiktok',
        title='**TikTok**',
        apps={'TikTok': App(programs=r'^TikTok\b|^BytedancePte\.Ltd\.TikTok')},
        text=_bullets(
            'In the app, **Profile** -> **☰** -> **Settings and privacy** -> **Security & permissions**: turn on '
            "**2-step verification** and remove devices you don't recognize in **Manage devices**",
            'Change your password and check that the email address and phone number are yours',
        ),
    ),
    AdviceEntry(
        key='x',
        title='**X (Twitter)**',
        apps={'X': App(programs=r'^X$|^Twitter\b|^9E2F88E3\.Twitter')},
        text=_bullets(
            '**Settings** -> **Security and account access** -> **Apps and sessions** -> **Sessions**: '
            '**Log out all other sessions**',
            '**Security** -> **Two-factor authentication**: turn it on; change your password',
            "**Apps and sessions** -> **Connected apps**: remove anything you don't recognize",
        ),
    ),
    AdviceEntry(
        key='pinterest_snapchat',
        title='**{found}**',
        apps={
            'Pinterest': App(programs=r'^Pinterest\b'),
            'Snapchat': App(programs=r'^Snapchat\b'),
        },
        text=_bullets(
            'Change your password, turn on two-factor authentication and log out of other devices in the security settings',
        ),
    ),

    # ---- Gaming ------------------------------------------------------------
    AdviceEntry(
        key='steam',
        title='**Steam**',
        apps={
            'Steam': App(programs=r'^Steam$|^Steam \(|^Steam \d', paths=r'\\Steam\\steam\.exe$'),
            'Steam Inventory Helper': App(extensions=r'^Steam Inventory Helper\b'),
            'CSFloat': App(extensions=r'^CSFloat\b'),
            'Augmented Steam': App(extensions=r'^Augmented Steam\b'),
            'SteamDB': App(extensions=r'^SteamDB\b'),
        },
        text=_bullets(
            'Deauthorize all other devices: https://store.steampowered.com/twofactor/manage',
            'Revoke your Web API key: https://steamcommunity.com/dev/apikey. Attackers use it to redirect your trades',
            'Change your password and use Steam Guard with the **Steam Mobile app**',
            'Check your trade offers (https://steamcommunity.com/my/tradeoffers) and market history',
        ),
    ),
    AdviceEntry(
        key='epic',
        title='**Epic Games**',
        apps={'Epic Games Launcher': App(programs=r'^Epic Games Launcher\b', paths=r'\\EpicGamesLauncher\.exe$')},
        text=_bullets(
            'Change your password and turn on two-factor authentication with an authenticator app: '
            'https://www.epicgames.com/account/password',
            'In **Password & Security**, use **Sign out everywhere** (you get a code by email)',
            "Check **Apps and Accounts** for connections you didn't make: https://www.epicgames.com/account/connections",
            'Check your transactions for purchases you didn\'t make',
        ),
    ),
    AdviceEntry(
        key='riot',
        title='**Riot Games**',
        apps={
            'Riot Client': App(programs=r'^Riot (?:Client|Vanguard)\b'),
            'League of Legends': App(programs=r'^League of Legends\b'),
            'VALORANT': App(programs=r'^VALORANT\b'),
        },
        text=_bullets(
            'Change your password, turn on multi-factor authentication and check the email address: '
            'https://account.riotgames.com',
            '**Login Management** -> **Log out everywhere**',
        ),
    ),
    AdviceEntry(
        key='battlenet',
        title='**Battle.net**',
        apps={'Battle.net': App(programs=r'^Battle\.net\b')},
        text=_bullets(
            'Change your password and check the email address in your Battle.net account settings (**Security**)',
            'Turn on the authenticator in the **Battle.net mobile app**',
        ),
    ),
    AdviceEntry(
        key='game_launchers',
        title='**{found}**',
        apps={
            'EA': App(programs=r'^EA app\b|^EA Desktop\b|^Origin$|^Origin \d'),
            'Ubisoft': App(programs=r'^Ubisoft Connect\b|^Uplay\b'),
            'Rockstar Games': App(programs=r'^Rockstar Games Launcher\b|^Rockstar Games Social Club\b'),
            'GOG': App(programs=r'^GOG GALAXY\b'),
            'Wargaming': App(programs=r'^Wargaming\.net Game Center\b'),
            'Escape from Tarkov': App(programs=r'^BsgLauncher\b|^Battlestate Games\b'),
            'FACEIT': App(programs=r'^FACEIT\b'),
        },
        text=_bullets(
            'Change your password and turn on 2-step verification in the account settings of each',
            _SIGN_OUT_GENERIC,
            'Check the email address and the linked accounts (Steam, Xbox, PlayStation, Twitch, ...)',
        ),
    ),
    AdviceEntry(
        key='playstation',
        title='**PlayStation Network**',
        apps={
            'PlayStation': App(programs=r'^PlayStation\b|^PS Remote Play\b'),
        },
        text=_bullets(
            'In your account management, open **Security**: change your password, turn on 2-step verification and '
            'use **Sign Out on All Devices**',
        ),
    ),
    AdviceEntry(
        key='amazon',
        title='**Amazon**',
        apps={
            'Amazon Games': App(programs=r'^Amazon Games\b'),
            'Prime Video': App(programs=r'^(?:Amazon )?Prime Video\b|^AmazonVideo\.PrimeVideo'),
            'Amazon': App(programs=r'^Amazon$|^Amazon Music\b|^AmazonMobileLLC\.'),
        },
        text=_bullets(
            'Change your password and turn on 2-step verification: **Your Account** -> **Login & security**. '
            'Changing the password signs you out of apps and websites',
            "In **Manage Your Content and Devices** -> **Devices**, deregister devices you don't recognize",
            'Check your orders, addresses and saved payment methods',
        ),
    ),
    AdviceEntry(
        key='roblox',
        title='**Roblox**',
        apps={
            'Roblox': App(programs=r'^Roblox\b|^ROBLOXCORPORATION\.ROBLOX', paths=r'\\Roblox\\Versions\\'),
            'RoPro': App(extensions=r'^RoPro\b'),
            'BTRoblox': App(extensions=r'^BTRoblox\b'),
        },
        text=_bullets(
            '**Settings** -> **Security**: **Log out of All Other Sessions** and turn on **2-Step Verification**',
            'Change your password and check that the email address is yours',
            'Check your Robux balance and transaction history',
        ),
    ),
    AdviceEntry(
        key='hoyoverse',
        title='**HoYoverse**',
        apps={
            'HoYoPlay': App(programs=r'^HoYoPlay\b'),
            'Genshin Impact': App(programs=r'^Genshin Impact\b'),
            'Honkai: Star Rail': App(programs=r'^Honkai\b'),
            'Zenless Zone Zero': App(programs=r'^Zenless Zone Zero\b'),
        },
        text=_bullets(
            'Change your password and check the linked email address and phone number: https://account.hoyoverse.com',
        ),
    ),
    AdviceEntry(
        key='minecraft_launchers',
        title='**Minecraft launchers ({found})**',
        apps={
            'CurseForge': App(programs=r'^CurseForge\b'),
            'Modrinth': App(programs=r'^Modrinth\b'),
            'Prism Launcher': App(programs=r'^Prism Launcher\b'),
            'Lunar Client': App(programs=r'^Lunar Client\b'),
            'Badlion Client': App(programs=r'^Badlion Client\b'),
            'Feather': App(programs=r'^Feather(?: Launcher| Client)?\b'),
            'TLauncher': App(programs=r'^TLauncher\b', paths=r'\\TLauncher\.exe$'),
        },
        text=_bullets(
            'Minecraft launchers keep a sign-in token for your Microsoft account: secure the Microsoft account as above '
            'and sign out everywhere',
            'Sign out of the launchers and sign in again once the PC is clean',
        ),
    ),

    # ---- Streaming and subscriptions --------------------------------------
    AdviceEntry(
        key='streamer',
        title='**Streaming ({found})**',
        apps={
            'OBS Studio': App(programs=r'^OBS Studio\b'),
            'Streamlabs': App(programs=r'^Streamlabs\b'),
            'XSplit': App(programs=r'^XSplit\b'),
            'Streamer.bot': App(paths=r'\\Streamer\.bot\.exe$'),
        },
        text=_bullets(
            'Your stream keys may be stolen: reset them on every platform you stream to (Twitch, YouTube, Kick, ...)',
            'Change the passwords of your streaming accounts, turn on 2FA and check the connected apps of your channel',
        ),
    ),
    AdviceEntry(
        key='spotify',
        title='**Spotify**',
        apps={'Spotify': App(programs=r'^Spotify\b|^SpotifyAB\.SpotifyMusic')},
        text=_bullets(
            'Change your password and use **Sign out everywhere**: https://www.spotify.com/account/overview',
            "This doesn't cover speakers, consoles and TVs: remove the ones you don't recognize on the **Apps** page of your account",
        ),
    ),
    AdviceEntry(
        key='video_subscriptions',
        title='**{found}**',
        apps={
            'Netflix': App(programs=r'^Netflix\b|^4DF9E0F8\.Netflix'),
            'Disney+': App(programs=r'^Disney\+|^Disney\.37853FC22B2CE'),
            'Crunchyroll': App(programs=r'^Crunchyroll\b'),
        },
        text=_bullets(
            'Change your password and sign out of all devices in your account settings',
        ),
    ),

    # ---- Cloud storage and work tools -------------------------------------
    AdviceEntry(
        key='cloud_storage',
        title='**Cloud storage ({found})**',
        apps={
            'Dropbox': App(programs=r'^Dropbox\b'),
            'MEGA': App(programs=r'^MEGAsync\b|^MEGA Desktop App\b'),
            'Box': App(programs=r'^Box(?: Drive| Tools)?$'),
            'pCloud': App(programs=r'^pCloud\b'),
            'Nextcloud': App(programs=r'^Nextcloud\b'),
        },
        text=_bullets(
            'Change your password and turn on 2-step verification',
            "Sign out of other web sessions and unlink devices you don't recognize",
            "Stop sharing files and links you didn't share yourself, and delete files you don't recognize",
        ),
    ),
    AdviceEntry(
        key='creative_tools',
        title='**{found}**',
        apps={
            'Adobe': App(programs=r'^Adobe Creative Cloud\b'),
            'Notion': App(programs=r'^Notion\b'),
            'Figma': App(programs=r'^Figma\b'),
            'Canva': App(programs=r'^Canva\b'),
            'Evernote': App(programs=r'^Evernote\b'),
        },
        text=_bullets(
            'Change your password and turn on 2-step verification',
            _SIGN_OUT_GENERIC,
            "Check shared files and invited people for anything you didn't do",
        ),
    ),
    AdviceEntry(
        key='ai_assistants',
        title='**AI assistants ({found})**',
        apps={
            'ChatGPT': App(programs=r'^ChatGPT\b|^OpenAI\.ChatGPT'),
            'Claude': App(programs=r'^Claude$|^Claude \d|^Claude\.Claude|^AnthropicPBC\.Claude'),
            'Perplexity': App(programs=r'^Perplexity\b'),
        },
        text=_bullets(
            'Change your password, turn on multi-factor authentication and log out of all devices in the security settings',
            'Your chat history may be stolen: check it for personal data you shared',
        ),
    ),
    AdviceEntry(
        key='work_access',
        title='**Work accounts ({found})**',
        apps={
            'Cisco Secure Client': App(programs=r'^Cisco (?:Secure Client|AnyConnect)\b'),
            'GlobalProtect': App(programs=r'^GlobalProtect\b'),
            'FortiClient': App(programs=r'^FortiClient\b'),
            'Ivanti Secure Access': App(programs=r'^(?:Ivanti|Pulse) Secure\b'),
            'Citrix Workspace': App(programs=r'^Citrix Workspace\b'),
            'VMware Horizon': App(programs=r'^VMware Horizon Client\b|^Omnissa Horizon Client\b'),
        },
        text=_bullets(
            'This PC had access to a company network. **Tell your IT department about the infection now**: '
            'the stolen work logins and sessions are their problem as much as yours',
        ),
    ),

    # ---- Developer and admin tools ----------------------------------------
    AdviceEntry(
        key='github',
        title='**GitHub / Git ({found})**',
        apps={
            'Git': App(programs=r'^Git(?: version)? \d|^Git$'),
            'GitHub Desktop': App(programs=r'^GitHub Desktop\b'),
            'GitKraken': App(programs=r'^GitKraken\b'),
            'Sourcetree': App(programs=r'^Sourcetree\b'),
        },
        text=_bullets(
            'Sign out of all other sessions: https://github.com/settings/sessions',
            'Revoke tokens you no longer need: https://github.com/settings/tokens and '
            'https://github.com/settings/personal-access-tokens',
            "Revoke authorized apps you don't recognize: https://github.com/settings/applications",
            'Replace your SSH keys: https://github.com/settings/keys',
            'Check the security log for anything you didn\'t do: https://github.com/settings/security-log',
            'Do the same on GitLab, Bitbucket or other code hosts you use',
        ),
    ),
    AdviceEntry(
        key='ide',
        title='**Code editors ({found})**',
        apps={
            'Visual Studio Code': App(programs=r'^Microsoft Visual Studio Code\b|^Visual Studio Code\b'),
            'Cursor': App(programs=r'^Cursor\b'),
            'JetBrains': App(programs=r'^(?:IntelliJ IDEA|PyCharm|WebStorm|Rider|CLion|GoLand|PhpStorm|RubyMine|DataGrip|JetBrains Toolbox)\b'),
        },
        text=_bullets(
            'Sign out of the editor\'s accounts (GitHub, Microsoft, JetBrains) and sign in again once the PC is clean',
            'Treat every secret in your local projects as stolen (`.env` files, API keys, database passwords, '
            'cloud credentials) and replace them',
            'If you publish packages (npm, PyPI, ...), revoke your access tokens, create new ones and check your '
            "packages for versions you didn't release",
        ),
    ),
    AdviceEntry(
        key='docker',
        title='**Docker**',
        apps={'Docker Desktop': App(programs=r'^Docker Desktop\b')},
        text=_bullets(
            'Revoke your Docker Hub personal access tokens and create new ones, change your password',
        ),
    ),
    AdviceEntry(
        key='cloud_cli',
        title='**Cloud and API tools ({found})**',
        apps={
            'AWS CLI': App(programs=r'^AWS Command Line Interface\b|^AWS CLI\b'),
            'Azure CLI': App(programs=r'^Microsoft Azure CLI\b|^Azure CLI\b'),
            'Google Cloud SDK': App(programs=r'^Google Cloud (?:SDK|CLI)\b'),
            'Heroku CLI': App(programs=r'^Heroku\b'),
            'Postman': App(programs=r'^Postman\b'),
        },
        text=_bullets(
            'The access keys and tokens these tools keep on the PC are readable: deactivate them and create new ones',
            'Check billing and your cloud accounts for resources you didn\'t create (often crypto miners)',
            'Postman: replace the API keys and passwords saved in your collections and environments',
        ),
    ),
    AdviceEntry(
        key='servers',
        title='**Saved server logins ({found})**',
        apps={
            'FileZilla': App(programs=r'^FileZilla\b', paths=r'\\filezilla\.exe$'),
            'WinSCP': App(programs=r'^WinSCP\b', paths=r'\\WinSCP\.exe$'),
            'PuTTY': App(programs=r'^PuTTY\b', paths=r'\\putty\.exe$'),
            'MobaXterm': App(programs=r'^MobaXterm\b', paths=r'\\MobaXterm[^\\]*\.exe$'),
            'Cyberduck': App(programs=r'^Cyberduck\b'),
            'Core FTP': App(programs=r'^Core ?FTP\b'),
            'SmartFTP': App(programs=r'^SmartFTP\b'),
            'Total Commander': App(programs=r'^Total Commander\b'),
            'Termius': App(programs=r'^Termius\b'),
            'SecureCRT': App(programs=r'^SecureCRT\b'),
            'mRemoteNG': App(programs=r'^mRemoteNG\b'),
            'Royal TS': App(programs=r'^Royal TS\b'),
            'RDCMan': App(paths=r'\\RDCMan\.exe$'),
        },
        text=_bullets(
            'The server passwords and keys saved in these programs are readable by the malware: change the password '
            'of every server, website (FTP) and router saved there',
            'Replace SSH keys and remove the old public keys from the servers',
        ),
    ),
    AdviceEntry(
        key='databases',
        title='**Database tools ({found})**',
        apps={
            'HeidiSQL': App(programs=r'^HeidiSQL\b'),
            'DBeaver': App(programs=r'^DBeaver\b'),
            'Navicat': App(programs=r'^Navicat\b'),
            'SQL Server Management Studio': App(programs=r'^(?:Microsoft )?SQL Server Management Studio\b'),
        },
        text=_bullets(
            'Change the passwords of the database connections saved there',
        ),
    ),
    AdviceEntry(
        key='vpn_configs',
        title='**VPN profiles ({found})**',
        apps={
            'OpenVPN': App(programs=r'^OpenVPN\b'),
            'WireGuard': App(programs=r'^WireGuard\b'),
        },
        text=_bullets(
            'VPN profiles contain the keys to your VPN: revoke them on the server or with your provider and create new ones',
        ),
    ),

    # ---- Mail clients ------------------------------------------------------
    AdviceEntry(
        key='mail_client',
        title='**Email programs ({found})**',
        apps={
            'Thunderbird': App(programs=r'^Mozilla Thunderbird\b|^Thunderbird\b'),
            'eM Client': App(programs=r'^eM Client\b'),
            'Mailbird': App(programs=r'^Mailbird\b'),
            'Mailspring': App(programs=r'^Mailspring\b'),
            'The Bat!': App(programs=r'^The Bat!'),
            'Foxmail': App(programs=r'^Foxmail\b'),
            'Postbox': App(programs=r'^Postbox\b'),
            'Pegasus Mail': App(programs=r'^Pegasus Mail\b'),
            'Opera Mail': App(programs=r'^Opera Mail\b'),
        },
        text=_bullets(
            'The passwords of the email accounts set up in these programs are stolen: change the password of every '
            'one of them, and use app passwords where the provider offers them',
        ),
    ),

    # ---- Remote access -----------------------------------------------------
    AdviceEntry(
        key='remote_access',
        title='**Remote access ({found})**',
        apps={
            'TeamViewer': App(programs=r'^TeamViewer\b'),
            'AnyDesk': App(programs=r'^AnyDesk\b', paths=r'\\AnyDesk\.exe$'),
            'RustDesk': App(programs=r'^RustDesk\b', paths=r'\\rustdesk\.exe$'),
            'Parsec': App(programs=r'^Parsec\b'),
            'Splashtop': App(programs=r'^Splashtop\b'),
            'RealVNC': App(programs=r'^(?:RealVNC|VNC Server|VNC Viewer)\b'),
            'TightVNC': App(programs=r'^TightVNC\b'),
            'UltraVNC': App(programs=r'^UltraVNC\b'),
            'Supremo': App(programs=r'^Supremo\b', paths=r'\\Supremo\.exe$'),
            'Ammyy Admin': App(paths=r'\\AA_v3[^\\]*\.exe$|\\Ammyy[^\\]*\.exe$'),
        },
        text=_bullets(
            "If you didn't install it yourself, tell us before you do anything else",
            'Otherwise change its password, turn off unattended access you don\'t need, and remove trusted devices '
            "and contacts you don't recognize",
        ),
    ),

    # ---- Consumer VPNs -----------------------------------------------------
    AdviceEntry(
        key='vpn',
        title='**VPN account ({found})**',
        apps={
            'NordVPN': App(programs=r'^NordVPN\b'),
            'ExpressVPN': App(programs=r'^ExpressVPN\b'),
            'Surfshark': App(programs=r'^Surfshark\b'),
            'CyberGhost': App(programs=r'^CyberGhost\b'),
            'Private Internet Access': App(programs=r'^Private Internet Access\b'),
            'Windscribe': App(programs=r'^Windscribe\b'),
            'hide.me': App(programs=r'^hide\.me\b'),
            'IPVanish': App(programs=r'^IPVanish\b'),
            'TunnelBear': App(programs=r'^TunnelBear\b'),
            'Hotspot Shield': App(programs=r'^Hotspot Shield\b'),
            'Mullvad': App(programs=r'^Mullvad\b'),
        },
        text=_bullets(
            'Change your password, turn on 2FA and sign out of other devices in your account',
            'Mullvad has no password: its account number is the login, and devices can be removed in your account',
        ),
    ),
)


# ---------------------------------------------------------------------------
# Matching
# ---------------------------------------------------------------------------

class _PatternIndex:
    """Many patterns tested on one text in one pass: an re2 Set where possible,
    each refused pattern compiled on its own (regex_engine)."""

    def __init__(self, patterns, owners):
        self.owners = owners  # pattern index -> (entry index, app name)
        self.regex_set, positions = regex_engine.build_set(patterns, ignore_case=True)
        self.positions = positions
        in_set = set(positions)
        self.singles = [
            (index, regex_engine.compile(pattern, ignore_case=True))
            for index, pattern in enumerate(patterns) if index not in in_set
        ]

    def owners_matching(self, text):
        if not text:
            return []
        hits = []
        if self.regex_set is not None:
            hits.extend(self.positions[i] for i in regex_engine.set_match(self.regex_set, text))
        hits.extend(index for index, compiled in self.singles if compiled is not None and compiled.search(text))
        return [self.owners[index] for index in hits]


_INDEXES = None


def _indexes():
    """(programs, extensions, paths) pattern indexes and the {id: owner} map, built once."""
    global _INDEXES
    if _INDEXES is None:
        sources = {'programs': ([], []), 'extensions': ([], []), 'paths': ([], [])}
        ids = {}
        for entry_index, entry in enumerate(CATALOG):
            for app_name, app in entry.apps.items():
                owner = (entry_index, app_name)
                for source in sources:
                    pattern = getattr(app, source)
                    if pattern:
                        sources[source][0].append(pattern)
                        sources[source][1].append(owner)
                for extension_id in app.ids:
                    ids[extension_id.lower()] = owner
        _INDEXES = tuple(_PatternIndex(*sources[name]) for name in ('programs', 'extensions', 'paths')) + (ids,)
    return _INDEXES


def _found_apps(lines):
    """{entry index: [app names in catalog order]} for the analyzer's lines."""
    programs, extensions, paths, ids = _indexes()
    found = {}

    def add(owner):
        found.setdefault(owner[0], set()).add(owner[1])

    for line in lines or ():
        components = line.get('components') or {}
        entry_type = line.get('parsed_entry_type') or ''
        name = components.get('name') or ''
        if entry_type in _PROGRAM_ENTRY_TYPES:
            for owner in programs.owners_matching(name):
                add(owner)
            # A Store package's folder: "5319275A.WhatsAppDesktop_2.2449.6.0_x64__cv1g1gvanyjgm".
            if entry_type == 'package':
                for owner in programs.owners_matching(components.get('filename') or ''):
                    add(owner)
        elif entry_type == _EXTENSION_ENTRY_TYPE:
            folder = components.get('filename') or ''
            for text in (name, folder):
                for owner in extensions.owners_matching(text):
                    add(owner)
            owner = ids.get(folder.lower())
            if owner:
                add(owner)
        for owner in paths.owners_matching(components.get('filepath') or ''):
            add(owner)
    return {
        entry_index: [app for app in CATALOG[entry_index].apps if app in apps]
        for entry_index, apps in found.items()
    }


def account_advice_for(payload):
    """`{'text', 'sections'}` for an analysis of a FRST / Addition log, else None.

    `text` holds the fitting sections in catalog order, separated by blank
    lines; `sections` lists `{'key', 'title', 'found'}` for each, `found` being
    the names of the apps that brought it up. Entries marked `always` are
    included even when none was found (`found` is then empty).
    """
    if not isinstance(payload, dict) or payload.get('log_type') not in ANALYZED_LOG_TYPES:
        return None
    found = _found_apps(payload.get('lines'))
    sections = []
    blocks = []
    for entry_index, entry in enumerate(CATALOG):
        apps = found.get(entry_index, [])
        if not apps and not entry.always:
            continue
        title = entry.title.replace('{found}', ', '.join(apps))
        sections.append({'key': entry.key, 'title': title, 'found': apps})
        blocks.append(f'{title}\n\n{entry.text}')
    return {'text': '\n\n'.join(blocks), 'sections': sections}


def fill_account_advice(text, advice_text):
    """`text` with {ACCOUNT_ADVICE} replaced by the sections. When none fits, the
    token's line goes, and with it one of the blank lines around it. The same as
    fillAccountAdvice in static/js/log_analyzer/shared.js."""
    if advice_text:
        return text.replace(ACCOUNT_ADVICE_TOKEN, advice_text)
    lines = text.split('\n')
    kept = []
    index = 0
    while index < len(lines):
        if lines[index].strip() != ACCOUNT_ADVICE_TOKEN:
            kept.append(lines[index].replace(ACCOUNT_ADVICE_TOKEN, ''))
        else:
            blank_before = bool(kept) and not kept[-1].strip()
            blank_after = index + 1 < len(lines) and not lines[index + 1].strip()
            if blank_before and blank_after:
                index += 1
        index += 1
    return '\n'.join(kept)


def attach_account_advice(payload):
    """Add `account_advice` to an analysis as it is served (never stored with it)."""
    if isinstance(payload, dict):
        payload['account_advice'] = account_advice_for(payload)
    return payload
