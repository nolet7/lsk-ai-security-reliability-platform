proxy_http_version 1.1;
proxy_connect_timeout 3s;
proxy_read_timeout 60s;
proxy_buffering off;
proxy_set_header Host $host;
proxy_set_header Connection "";
proxy_set_header Cookie "";
