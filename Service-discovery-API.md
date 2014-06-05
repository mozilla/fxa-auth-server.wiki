## GET /v1/services

Returns a dictionary mapping well known service names to service endpoints.

### Request

```sh
curl -v \
-X GET \
-H "Content-Type: application/json" \
"https://api.accounts.firefox.com/v1/services"
```

### Response

Successful requests will produce a "200 OK" response with following format:

```json
{
  "com.firefox.sync.v15.tokenserver": "https://token.services.mozilla.com/1.0/sync/1.5",
  "com.firefox.accounts": "https://accounts.firefox.com/",
  "com.mozilla.services.loop.v1": "https://loop.services.mozilla.com/" 
}
```
