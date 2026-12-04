package main

import (
 "context"
 "encoding/json"
 "fmt"
 "io"
 "log"
 "net"
 "net/http"
 "os"
 "runtime"
 "strconv"
 "strings"
 "sync"
 "syscall"
 "time"
)

type connKey struct{}
// Deliberately retain completed objects to test that memory presence does not
// imply an active request. Analysis does not receive this list or these labels.
var retired []any
var mu sync.Mutex
var release = make(chan struct{})

func evidence(w http.ResponseWriter, r *http.Request, state string) {
 c, _ := r.Context().Value(connKey{}).(net.Conn)
 fd := -1
 if sc, ok := c.(syscall.Conn); ok { raw, _ := sc.SyscallConn(); raw.Control(func(n uintptr) { fd=int(n) }) }
 b:=make([]byte,128); n:=runtime.Stack(b,false)
 goid,_:=strconv.Atoi(strings.Fields(string(b[:n]))[1])
 record:=map[string]any{"state":state,"path":r.URL.Path,"token":r.Header.Get("X-Request-Id"),"goid":goid,"request":fmt.Sprintf("%p",r),"response":fmt.Sprintf("%p",w),"connection":fmt.Sprintf("%p",c),"fd":fd,"local":c.LocalAddr().String(),"remote":c.RemoteAddr().String(),"unix_ns":time.Now().UnixNano()}
 data,_:=json.Marshal(record); fmt.Println(string(data))
}

func main() {
 if len(os.Args)>1 && os.Args[1]=="client" {
  var wg sync.WaitGroup
  for _, peer := range strings.Split(os.Getenv("PEERS"),",") {
   for i:=0;i<2;i++ { wg.Add(1); go func(peer string, i int) {
    defer wg.Done()
    tr:=&http.Transport{MaxConnsPerHost:1,DisableCompression:true}
    cl:=&http.Client{Transport:tr}
    for _, kind:=range []string{"fast","hold"} {
     req,_:=http.NewRequest("GET",fmt.Sprintf("http://%s:8080/%s/%d",peer,kind,i),nil)
     req.Header.Set("X-Request-Id","shared-token-negative-control")
     resp,err:=cl.Do(req); if err!=nil { log.Print(err); return }; io.Copy(io.Discard,resp.Body); resp.Body.Close()
    }
   }(peer,i) }
  }
  wg.Wait(); select{}
 }
 mux:=http.NewServeMux()
 mux.HandleFunc("/fast/",func(w http.ResponseWriter,r *http.Request){
  evidence(w,r,"completed_control"); mu.Lock(); retired=append(retired,r,w); mu.Unlock(); io.WriteString(w,"warmup\n")
 })
 mux.HandleFunc("/hold/",func(w http.ResponseWriter,r *http.Request){
  evidence(w,r,"active"); <-release; io.WriteString(w,r.URL.Path); runtime.KeepAlive(r)
 })
 mux.HandleFunc("/health",func(w http.ResponseWriter,r *http.Request){io.WriteString(w,"ok")})
 mux.HandleFunc("/stacks",func(w http.ResponseWriter,r *http.Request){b:=make([]byte,1<<20); n:=runtime.Stack(b,true); w.Write(b[:n])})
 srv:=&http.Server{Addr:":8080",Handler:mux,ConnContext:func(ctx context.Context,c net.Conn) context.Context {return context.WithValue(ctx,connKey{},c)}}
 log.Fatal(srv.ListenAndServe())
}
