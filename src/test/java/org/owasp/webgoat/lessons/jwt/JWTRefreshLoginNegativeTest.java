/*
 * SPDX-FileCopyrightText: Copyright © 2026 WebGoat authors
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
package org.owasp.webgoat.lessons.jwt;

import static org.hamcrest.Matchers.is;
import static org.owasp.webgoat.lessons.jwt.JWTRefreshEndpoint.PASSWORD;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import com.fasterxml.jackson.databind.ObjectMapper;
import java.util.Map;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.owasp.webgoat.WithWebGoatUser;
import org.owasp.webgoat.container.plugins.LessonTest;
import org.springframework.http.MediaType;
import org.springframework.test.web.servlet.MvcResult;
import org.springframework.test.web.servlet.request.MockMvcRequestBuilders;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;

/**
 * Negative tests for the login endpoint {@code POST /JWT/refresh/login}: each test targets one
 * control and must FAIL if that control is removed from {@link JWTRefreshEndpoint}.
 */
@WithWebGoatUser
class JWTRefreshLoginNegativeTest extends LessonTest {

  private static final String LOGIN = "/JWT/refresh/login";
  private static final String CHECKOUT = "/JWT/refresh/checkout";
  private final ObjectMapper objectMapper = new ObjectMapper();

  @BeforeEach
  void setup() {
    this.mockMvc = MockMvcBuilders.webAppContextSetup(this.wac).build();
  }

  private MvcResult login(Object json) throws Exception {
    return mockMvc
        .perform(
            MockMvcRequestBuilders.post(LOGIN)
                .contentType(MediaType.APPLICATION_JSON)
                .content(objectMapper.writeValueAsString(json)))
        .andReturn();
  }

  /** Authentication: a wrong password must not yield tokens. Control: PASSWORD.equals(password). */
  @Test
  void authentication_wrongPasswordIsRejectedWithoutTokens() throws Exception {
    MvcResult result = login(Map.of("user", "Jerry", "password", PASSWORD + "x"));

    org.junit.jupiter.api.Assertions.assertEquals(401, result.getResponse().getStatus());
    org.junit.jupiter.api.Assertions.assertFalse(
        result.getResponse().getContentAsString().contains("access_token"));
  }

  /**
   * Authorization: Jerry's valid token must not grant Tom's privileges, and a token whose payload
   * was tampered with (signature no longer matches) must be refused. Controls: the "Tom" user check
   * and signature verification.
   */
  @Test
  void authorization_jerryTokenCannotActAsTom() throws Exception {
    MvcResult result = login(Map.of("user", "Jerry", "password", PASSWORD));
    String jerryToken =
        objectMapper.readValue(result.getResponse().getContentAsString(), Map.class)
            .get("access_token")
            .toString();

    mockMvc
        .perform(MockMvcRequestBuilders.post(CHECKOUT).header("Authorization", "Bearer " + jerryToken))
        .andExpect(status().isOk())
        .andExpect(jsonPath("$.lessonCompleted", is(false)));

    // Swap the payload for one claiming user=Tom, keep Jerry's signature.
    String[] parts = jerryToken.split("\\.");
    String tomPayload =
        java.util.Base64.getUrlEncoder()
            .withoutPadding()
            .encodeToString("{\"admin\":\"true\",\"user\":\"Tom\"}".getBytes());
    String forged = parts[0] + "." + tomPayload + "." + parts[2];
    mockMvc
        .perform(MockMvcRequestBuilders.post(CHECKOUT).header("Authorization", "Bearer " + forged))
        .andExpect(status().isOk())
        .andExpect(jsonPath("$.lessonCompleted", is(false)));
  }

  /**
   * Input validation: fields of the wrong type or absurd length must give 400, never a 500 or a
   * successful login. Control: type and length checks in follow().
   */
  @Test
  void inputValidation_wrongTypesAndOversizedInputGive400() throws Exception {
    org.junit.jupiter.api.Assertions.assertEquals(
        400, login(Map.of("user", 123, "password", PASSWORD)).getResponse().getStatus());
    org.junit.jupiter.api.Assertions.assertEquals(
        400,
        login(Map.of("user", "Jerry", "password", java.util.List.of("a"))).getResponse().getStatus());
    org.junit.jupiter.api.Assertions.assertEquals(
        400,
        login(Map.of("user", "Jerry", "password", "A".repeat(10_000))).getResponse().getStatus());
  }

  /**
   * Error handling: failures must not leak details. Unknown user and wrong password must be
   * indistinguishable (same status, empty body) and malformed JSON must not expose exception text.
   * Control: the generic 401 without body in follow().
   */
  @Test
  void errorHandling_failuresDoNotLeakDetails() throws Exception {
    MvcResult wrongPassword = login(Map.of("user", "Jerry", "password", "nope"));
    MvcResult unknownUser = login(Map.of("user", "Nobody", "password", "nope"));

    org.junit.jupiter.api.Assertions.assertEquals(401, wrongPassword.getResponse().getStatus());
    org.junit.jupiter.api.Assertions.assertEquals(401, unknownUser.getResponse().getStatus());
    org.junit.jupiter.api.Assertions.assertEquals(
        "", wrongPassword.getResponse().getContentAsString());
    org.junit.jupiter.api.Assertions.assertEquals(
        wrongPassword.getResponse().getContentAsString(),
        unknownUser.getResponse().getContentAsString());

    mockMvc
        .perform(
            MockMvcRequestBuilders.post(LOGIN)
                .contentType(MediaType.APPLICATION_JSON)
                .content("{\"user\": "))
        .andExpect(status().isBadRequest())
        .andExpect(
            result ->
                org.junit.jupiter.api.Assertions.assertFalse(
                    result.getResponse().getContentAsString().contains("Exception")));
  }
}
