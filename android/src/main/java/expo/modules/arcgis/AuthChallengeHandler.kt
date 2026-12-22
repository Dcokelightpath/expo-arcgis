package expo.modules.arcgis

import com.arcgismaps.ArcGISEnvironment
import com.arcgismaps.httpcore.authentication.ArcGISAuthenticationChallenge
import com.arcgismaps.httpcore.authentication.ArcGISAuthenticationChallengeHandler
import com.arcgismaps.httpcore.authentication.ArcGISAuthenticationChallengeResponse
import com.arcgismaps.httpcore.authentication.OAuthUserConfiguration
import com.arcgismaps.httpcore.authentication.OAuthUserCredential
import com.arcgismaps.httpcore.authentication.OAuthUserSignIn
import com.arcgismaps.httpcore.authentication.TokenCredential
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.launch
import android.util.Log

/**
 * Reactive token-auth handler — the pattern the docs recommend over pre-adding credentials by hand.
 * The SDK calls this whenever a secured resource needs credentials, passing the exact [challenge]
 * (URL / referer), so the right token is minted for the right resource at the right time.
 */
object AuthChallengeHandler : ArcGISAuthenticationChallengeHandler {
  private var username: String? = null
  private var password: String? = null
  private var tokenExpirationMinutes: Int? = null

  /**
   * Stores (or clears, when null) the login the handler uses to mint token credentials on demand.
   * [tokenExpirationMinutes] is forwarded to [TokenCredential.createWithChallenge]; pass null to
   * use the server's default expiry.
   */
  fun setCredentials(username: String?, password: String?, tokenExpirationMinutes: Int? = null) {
    this.username = username
    this.password = password
    this.tokenExpirationMinutes = tokenExpirationMinutes
  }

  override suspend fun handleArcGISAuthenticationChallenge(
    challenge: ArcGISAuthenticationChallenge,
  ): ArcGISAuthenticationChallengeResponse {
    val user = username ?: return ArcGISAuthenticationChallengeResponse.ContinueAndFail
    val pass = password ?: return ArcGISAuthenticationChallengeResponse.ContinueAndFail
    return TokenCredential.createWithChallenge(challenge, user, pass, tokenExpirationMinutes)
      .map { ArcGISAuthenticationChallengeResponse.ContinueWithCredential(it) }
      .getOrElse { ArcGISAuthenticationChallengeResponse.ContinueAndFail }
  }
}

/**
 * Drives an OAuth user sign-in across two JS calls (the SDK can't present a browser itself on
 * Android): `start` kicks off the flow and returns the authorize URL for JS to open in a browser;
 * `complete` finishes it with the redirect URL and caches the credential.
 */

object OAuthController {
  private const val TAG = "ArcGISAuth"

  private val scope = CoroutineScope(Dispatchers.Main + SupervisorJob())
  private var signIn: OAuthUserSignIn? = null
  private var completion: CompletableDeferred<Unit>? = null

  /** Starts OAuth and returns the authorization URL. */
  suspend fun start(
    portalUrl: String,
    clientId: String,
    redirectUrl: String
  ): String {

    Log.i(TAG, "START 1: OAuthController.start entered")
    Log.i(TAG, "Portal URL: $portalUrl")
    Log.i(TAG, "Redirect URI: $redirectUrl")
    Log.i(TAG, "Client ID configured: ${clientId.isNotBlank()}")

    val configuration = OAuthUserConfiguration(
      portalUrl,
      clientId,
      redirectUrl
    )

    Log.i(TAG, "START 2: OAuthUserConfiguration created")

    val authorizeUrl = CompletableDeferred<String>()

    Log.i(TAG, "START 3: Launching OAuthUserCredential.create")

    scope.launch {
      try {
        Log.i(TAG, "START 4: Calling OAuthUserCredential.create")

        OAuthUserCredential.create(configuration) { request ->

          Log.i(TAG, "START 5: OAuth authorization callback invoked")

          Log.i(
            TAG,
            "Authorization URL host: ${android.net.Uri.parse(request.authorizeUrl).host}"
          )

          signIn = request

          authorizeUrl.complete(request.authorizeUrl)

          Log.i(TAG, "START 6: Authorization URL completed")
        }.onSuccess { credential ->

          Log.i(TAG, "OAuth credential creation succeeded")

          ArcGISEnvironment.authenticationManager
            .arcGISCredentialStore.add(credential)

          Log.i(TAG, "OAuth credential stored successfully")

          completion?.complete(Unit)

        }.onFailure { error ->

          Log.e(TAG, "OAuthUserCredential.create FAILED", error)

          authorizeUrl.completeExceptionally(error)
          completion?.completeExceptionally(error)
        }

      } catch (error: Exception) {

        Log.e(TAG, "Unexpected exception during OAuth initialization", error)

        authorizeUrl.completeExceptionally(error)
      }
    }

    Log.i(TAG, "START 7: Waiting for authorization URL")

    return try {
      val result = authorizeUrl.await()

      Log.i(TAG, "START 8: Authorization URL returned to JavaScript")

      result

    } catch (error: Exception) {

      Log.e(TAG, "Failed waiting for authorization URL", error)

      throw error
    }
  }

  /** Completes OAuth using the browser redirect URL. */
  suspend fun complete(redirectUrl: String) {

    Log.i(TAG, "COMPLETE 1: OAuthController.complete entered")

    val done = CompletableDeferred<Unit>()
    completion = done

    Log.i(TAG, "COMPLETE 2: Passing redirect to OAuth SDK")

    try {
      signIn?.complete(redirectUrl)

      Log.i(TAG, "COMPLETE 3: Waiting for credential storage")

      done.await()

      Log.i(TAG, "COMPLETE 4: OAuth completed successfully")

    } catch (error: Exception) {

      Log.e(TAG, "OAuth completion failed", error)

      throw error
    }
  }
}
