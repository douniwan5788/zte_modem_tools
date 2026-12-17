# ENV

```
python3 -m venv .venv
source ./.venv/bin/activate
pip install -r requirements.txt
```

# zte_factroymode.py

open telnet(use embed user/pass to 192.168.1.1 80):

`python3 zte_factroymode.py telnet`

or custom args

`python3 zte_factroymode.py --user CUAdmin --pass CUAdmin --ip 192.168.1.1 --port 80 telnet open`

For firmware using the `re_rand=` or `mipsrand=` branch, supply the client NIC MAC address; it is required to build the SendInfo payload:

`python3 zte_factroymode.py --ip 192.168.1.1 --mac 00:07:29:55:35:57 telnet open`

```shell
$ python3 ./zte_factroymode.py -h
usage: zte_factroymode [-h] [--user USER [USER ...]] [--pass PASS [PASS ...]] [--ip IP] [--port PORT] [--mac MAC] {telnet,serial} ...

options:
  -h, --help            show this help message and exit
  --user USER [USER ...], -u USER [USER ...]
                        factorymode auth username (default: ['factorymode', 'CMCCAdmin', 'CUAdmin', 'telecomadmin', 'cqadmin', 'user', 'admin', 'cuadmin', 'lnadmin', 'useradmin'])
  --pass PASS [PASS ...], -p PASS [PASS ...]
                        factorymode auth password (default: ['nE%jA@5b', 'aDm8H%MdA', 'CUAdmin', 'nE7jA%5m', 'cqunicom', '1620@CTCC', '1620@CUcc', 'admintelecom', 'cuadmin', 'lnadmin'])
  --ip IP               route ip (default: 192.168.1.1)
  --port PORT           router http port (default: 80)
  --mac MAC, -m MAC     client NIC MAC address (required for re_rand and mipsrand branches) (default: None)

subcommands:
  valid subcommands

  {telnet,serial}       supported commands
    telnet              control telnet services on/off
    serial              control /proc/serial on/off

https://github.com/douniwan5788/zte_modem_tools
```

## Supported webFac branches

The tool detects the branch from the `SendSq.gch` response:

| Branch | Response format      | Key pool (after XOR 0xA5) | SendInfo payload |
|--------|----------------------|---------------------------|------------------|
| A      | empty                | `AES_KEY_POOL`            | skipped          |
| B      | `newrand=N`          | `AES_KEY_POOL_NEW`        | legacy `info=6`, magic `info=12` fallback |
| C      | `re_rand=N&M&<mac>`  | `AES_KEY_POOL_2025`       | 34-word RSA payload (`info=34`) |
| M      | `mipsrand=N`         | `AES_KEY_POOL_MIPS`       | 24-word fixed-exponent payload (`info=24`) |

The C and M branch payloads and commands follow `qqiu13/Zte_Onu_py`. The branch command format carries a client
millisecond timestamp (`time...`) before `version50`/`version76` and `mode=2`.

## Tests

```shell
python3 -m unittest discover -s test -v
```

# zte_hardcode_dump.py

decrypt /etc/hardcodefile

`./zte_hardcode_dump.py test/hardcode test/hardcodefile/*`

```shell
$ python3 ./zte_hardcode_dump.py -h
usage: zte_hardcode_dump [-h] hardcode hardcodefile [hardcodefile ...]

positional arguments:
  hardcode      the /etc/hardcode file which contains root key
  hardcodefile  config files under /etc/hardcodefile

options:
  -h, --help    show this help message and exit

https://github.com/douniwan5788/zte_modem_tools
```
