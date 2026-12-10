// A guest client of scripts/proxy-e2e.sh, the C#-only harness of the HTTP
// egress proxy (docs/port/http-proxy.md): Java's HttpClient, which trusts
// the JDK's cacerts store.
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;

public class Fetch {
    public static void main(String[] args) throws Exception {
        HttpClient c = HttpClient.newBuilder().version(HttpClient.Version.HTTP_1_1).build();
        HttpResponse<String> r = c.send(HttpRequest.newBuilder(URI.create(args[0])).build(), HttpResponse.BodyHandlers.ofString());
        System.out.println("java status " + r.statusCode());
        System.out.print(r.body());
    }
}
