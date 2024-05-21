package org.hyperledger.identus.pollux.core.service.serdes

import io.circe.*
import io.circe.generic.semiauto.*
import org.hyperledger.identus.pollux.core.model.presentation.Options
case class SDJwtPresentationRequest(claims: Json)
case class SDJwtPresentation(options: Options, claims: Json)

object SDJwtPresentationRequest {
  given Encoder[SDJwtPresentationRequest] = deriveEncoder[SDJwtPresentationRequest]
  given Decoder[SDJwtPresentationRequest] = deriveDecoder[SDJwtPresentationRequest]
}
object SDJwtPresentation {
  given Encoder[SDJwtPresentation] = deriveEncoder[SDJwtPresentation]
  given Decoder[SDJwtPresentation] = deriveDecoder[SDJwtPresentation]
}
