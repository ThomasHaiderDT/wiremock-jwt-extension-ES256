package org.wiremock;

import com.github.tomakehurst.wiremock.WireMockServer;
import com.github.tomakehurst.wiremock.core.WireMockConfiguration;
import org.wiremock.extension.jwt.JwtExtensionFactory;

public class Main {
	public static void main(String[] args) {
		WireMockServer wireMockServer = new WireMockServer(
				WireMockConfiguration.options()
						.extensions(new JwtExtensionFactory())
						.port(7001)
		);
		wireMockServer.start();

		System.out.println("WireMock server started at: http://localhost:8080");

		Runtime.getRuntime().addShutdownHook(new Thread(wireMockServer::stop));
	}
}
