# WeeDNS

**A _wee_ DNS lookup CLI**

Includes:

- Stub (default) and trace (`--trace`) modes
- Parsing of raw DNS messages
- Currently supported records: CNAME, A, AAAA, NS, SOA
- UDP (default) and TCP (`--tcp`) based lookup

## Usage

```sh
weedns <domain> <record-type> [--trace] [--tcp]
```

Example:

```
$ weedns example.com a

response received from 192.168.1.1:53, size: 61 bytes
ID: 16220, Questions: 1, Answers: 2, NS: 0, Additional: 0, AA: false

Questions:
example.com  A

Answer records:
example.com     172     A       104.20.23.154
example.com     172     A       172.66.147.243

Authority records: <NONE>

Additional records: <NONE>
```

