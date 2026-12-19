p='runner/worker.go'
s=open(p).read()
a='import (\n\t"io"\n'
b='\tresp, err := c.client.Get(url)\n'
assert s.count(a)==1 and s.count(b)==1
s=s.replace(a,'import (\n\t"io"\n\t"net/http"\n\t"os"\n')
new='''\treq, rerr := http.NewRequest("GET", url, nil)
\tif rerr != nil {
\t\treturn Result{ResStatus: ResultHTTPError, Status: aurora.Red("HTTP ERROR"), Entry: Fingerprint{}, ResponseBody: ""}
\t}
\tif hf := os.Getenv("SUBZY_HEADERS_FILE"); hf != "" {
\t\tif data, ferr := os.ReadFile(hf); ferr == nil {
\t\t\tfor _, line := range strings.Split(string(data), "\\n") {
\t\t\t\tif i := strings.Index(line, ": "); i > 0 {
\t\t\t\t\treq.Header.Set(line[:i], strings.TrimSpace(line[i+2:]))
\t\t\t\t}
\t\t\t}
\t\t}
\t}
\tresp, err := c.client.Do(req)
'''
s=s.replace(b,new)
open(p,'w').write(s)
print("patched")
