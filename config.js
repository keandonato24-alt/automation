/* Trigvo login settings.
   Both values are public identifiers, not secrets. Get them from Amazon Cognito:
   - region: the AWS region of your user pool, for example "ap-southeast-1"
   - clientId: the "Client ID" of the user pool's app client (an app client WITHOUT a client secret)
   While either value is still a placeholder, login is off and the builder stays open. */
window.TRIGVO_CONFIG = {
  region: "PUT_REGION_HERE",
  clientId: "PUT_CLIENT_ID_HERE"
};
