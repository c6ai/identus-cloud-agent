package org.hyperledger.identus.pollux.core.service.serdes

import zio.json.*
import org.hyperledger.identus.pollux.core.model.presentation.Options

case class SDJwtPresentationRequest(claims: ast.Json)
case class SDJwtPresentation(options: Options, claims: ast.Json)

object SDJwtPresentationRequest {
  given JsonDecoder[SDJwtPresentationRequest] = DeriveJsonDecoder.gen[SDJwtPresentationRequest]
  given JsonEncoder[SDJwtPresentationRequest] = DeriveJsonEncoder.gen[SDJwtPresentationRequest]
}

object SDJwtPresentation {
  given JsonDecoder[Options] = DeriveJsonDecoder.gen[Options]
  given JsonEncoder[Options] = DeriveJsonEncoder.gen[Options]

  given JsonDecoder[SDJwtPresentation] = DeriveJsonDecoder.gen[SDJwtPresentation]
  given JsonEncoder[SDJwtPresentation] = DeriveJsonEncoder.gen[SDJwtPresentation]
}
