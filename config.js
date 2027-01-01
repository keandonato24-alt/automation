/* Trigvo login settings.
   Both values are public identifiers, not secrets. Get them from Amazon Cognito:
   - region: the AWS region of your user pool, for example "ap-southeast-1"
   - clientId: the "Client ID" of the user pool's app client (an app client WITHOUT a client secret)
   - domain: the user pool's Cognito domain, for example "trigvo-1234.auth.ap-northeast-1.amazoncognito.com".
     It is only needed for "Continue with Google". While it is a placeholder, the Google button stays hidden.
   - apiUrl: the Function URL of the "trigvo-workflows-api" Lambda, for example "https://abc123.lambda-url.ap-northeast-1.on.aws".
     While it is a placeholder, workflows are not saved.
   While region or clientId is still a placeholder, login is off and the builder stays open. */
window.TRIGVO_CONFIG = {
  region: "ap-northeast-1",
  clientId: "gvjhqh4758lsl35d7dt6js1p",
  domain: "ap-northeast-1mkffbe9tl.auth.ap-northeast-1.amazoncognito.com",
  apiUrl: "https://imgebt7bfuwhnswcou7tzmw2fi0ntkgt.lambda-url.ap-northeast-1.on.aws"
};
