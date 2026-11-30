/*
 * Wazuh shared modules utils
 * Copyright (C) Wazuh Inc.
 *
 * This program is free software; you can redistribute it and/or modify it
 * under the terms of either the GNU General Public License, version 2, or
 * the GNU Affero General Public License, version 3 or (at your option) any
 * later version, both as published by the Free Software Foundation.
 *
 * SPDX-License-Identifier: GPL-2.0-only OR AGPL-3.0-or-later
 */

#ifndef _URL_REQUEST_HPP
#define _URL_REQUEST_HPP

#include "json.hpp"
#include "secureCommunication.hpp"
#include <atomic>
#include <functional>
#include <optional>
#include <string>
#include <string_view>
#include <unordered_set>
#include <variant>

enum SOCKET_TYPE
{
    SOCKET_UNIX,
    SOCKET_TCP
};

enum class CurlHandlerTypeEnum
{
    SINGLE,
    MULTI
};

// HTTP headers used by default in queries.
const std::unordered_set<std::string> DEFAULT_HEADERS {
    "Content-Type: application/json", "Accept: application/json", "Accept-Charset: utf-8"};

/**
 * @brief This class is an abstraction of URL.
 * It is a base class to store the type/configuration of the request to made.
 */
class URL
{
public:
    virtual ~URL() = default;
    /**
     * @brief Returns the socket path.
     * @return Socket path.
     */
    std::string unixSocketPath() const
    {
        return m_sock;
    }

    /**
     * @brief Returns the URL host.
     * @return URL host.
     */
    std::string url() const
    {
        return m_url;
    };

    /**
     * @brief Returns the socket type.
     * @return Socket type.
     */
    SOCKET_TYPE socketType() const
    {
        return m_socketType;
    };

protected:
    /**
     * @brief Variable to store the socket type.
     */
    SOCKET_TYPE m_socketType;
    /**
     * @brief Variable to store the socket URL.
     */
    std::string m_url;
    /**
     * @brief Variable to store the socket path.
     */
    std::string m_sock;
};

/**
 * @brief This class is used to configure a HTTP Unix socket.
 */
class HttpUnixSocketURL final : public URL
{
public:
    /**
     * @brief Constructor for HttpUnixSocketURL class.

     * @param sock Unix socket path.
     * @param url Socket URL.
     */
    HttpUnixSocketURL(const std::string& sock, const std::string& url)
    {
        m_socketType = SOCKET_UNIX;
        m_sock = sock;
        m_url = url;
    }
};

/**
 * @brief This class is used to configure a TCP socket.
 */
class HttpURL final : public URL
{
public:
    /**
     * @brief Constructor for HttpURL class.
     * @param url Socket URL.
     */
    HttpURL(const std::string& url)
    {
        m_socketType = SOCKET_TCP;
        m_url = url;
    }
};

/**
 * @struct TRequestParameters
 * @brief The structure groups all the parameters required for the request, like the URL, the data to be sent, the
 * headers, etc. They can be thought of as "what" to do.
 * @tparam T Type of the data to be sent, could be a string(default) or a nlohmann::json.
 */
template<typename T = std::string>
struct TRequestParameters
{
    /**
     * @brief URL to send the request.
     *
     */
    const URL& url;

    /**
     * @brief Data to send (string, string_view or nlohmann::json).
     *
     */
    const T& data = {};

    /**
     * @brief Secure communication object.
     *
     */
    const SecureCommunication& secureCommunication = {};

    /**
     * @brief Headers to be added to the query.
     *
     */
    const std::unordered_set<std::string>& httpHeaders = DEFAULT_HEADERS;
};

using RequestParameters = TRequestParameters<>;
using RequestParametersJson = TRequestParameters<nlohmann::json>;
using RequestParametersStringView = TRequestParameters<std::string_view>;
/**
 * @brief Start of the error message passed to 'onError' when the response body exceeds
 * 'ConfigurationParameters::maxResponseSize'. The transfer is aborted, so the status code received by 'onError' does
 * not tell this case apart from a connection failure: compare the message against this prefix instead.
 */
constexpr std::string_view RESPONSE_TOO_LARGE_MESSAGE_PREFIX {"Response body exceeds the maximum size"};

/**
 * @brief Error message passed to 'onError', with the 3xx status code, when the server answers with a redirection and
 * 'ConfigurationParameters::followRedirects' is false.
 */
constexpr std::string_view REDIRECTION_NOT_FOLLOWED_MESSAGE {"Redirection not followed"};

/**
 * @struct ConfigurationParameters
 * @brief The structure groups all the parameters that modify the behavior of the request, like the timeout, library
 * parameters configuration, etc; and everything that changes the way the request is performed.
 * They can be thought of as "how" to do.
 */
struct ConfigurationParameters
{
    /**
     * @brief Maximum time in miliseconds that the request is allowed to take.
     *
     */
    const long timeout = 0;

    /**
     * @brief Type of the cURL handler. Default is 'SINGLE'.
     *
     */
    const CurlHandlerTypeEnum& handlerType = CurlHandlerTypeEnum::SINGLE;

    /**
     * @brief Flag used to interrupt the handler when the 'handlerType' is set to 'MULTI'.
     *
     */
    const std::atomic<bool>& shouldRun = true;

    /**
     * @brief User agent to be used in the request.
     *
     */
    const std::string& userAgent = {};

    /**
     * @brief Maximum size in bytes of the response body kept in memory, counted after content decoding. Zero means no
     * limit. Not applied to 'outputFile'.
     *
     */
    const size_t maxResponseSize = 0;

    /**
     * @brief Content encodings negotiated with the server (the 'Accept-Encoding' request header), passed to libcurl as
     * CURLOPT_ACCEPT_ENCODING. The default, an empty string, advertises every encoding the linked libcurl can decode
     * (deflate and gzip, plus br or zstd when built in); std::nullopt sends no 'Accept-Encoding' header and leaves a
     * received 'Content-Encoding' undecoded; any other value is sent verbatim (e.g. "gzip" or "identity").
     *
     */
    const std::optional<std::string> acceptEncoding = std::string {};

    /**
     * @brief Whether a redirection answer (301, 302, 303, 307 or 308) is followed. When false no request is sent to the
     * redirection target and the answer is reported to 'onError' with its status code, the message
     * 'REDIRECTION_NOT_FOLLOWED_MESSAGE' and its body, like a 4xx or 5xx answer.
     *
     */
    const bool followRedirects = true;
};

/**
 * @struct PostRequestParameters
 * @brief The structure groups all the parameters related to the actions to be performed after the request is made, like
 * error handling, results processing, etc. They can be thought of as "what to do after".
 */
template<typename T = const std::string&>
struct TPostRequestParameters
{
    /**
     * @brief Callback to be called when the request is successful.
     *
     */
    std::function<void(T)> onSuccess = [](auto) {
    };

    /**
     * @brief Callback to be called when an error occurs.
     *
     */
    std::function<void(const std::string&, const long, const std::string&)> onError = {};

    /**
     * @brief File name of to store the output data.
     *
     */
    std::string outputFile {};
};
using PostRequestParameters = TPostRequestParameters<>;
using PostRequestParametersRValue = TPostRequestParameters<std::string&&>;

/**
 * @brief This class is an interface to perform URL requests.
 * It provides a simple interface to send HTTP requests.
 */
class IURLRequest
{
public:
    virtual ~IURLRequest() = default;
    /**
     * @brief Virtual method to download a file from a URL.
     *
     * @param requestParameters Parameters to be used in the request. Mandatory.
     * @param postRequestParameters Parameters that define the behavior after the request is made.
     * @param configurationParameters Parameters to configure the behavior of the request.
     */
    virtual void download(std::variant<TRequestParameters<std::string>,
                                       TRequestParameters<nlohmann::json>,
                                       TRequestParameters<std::string_view>> requestParameters,
                          std::variant<TPostRequestParameters<const std::string&>,
                                       TPostRequestParameters<std::string&&>> postRequestParameters,
                          ConfigurationParameters configurationParameters) = 0;

    /**
     * @brief Virtual method to send a POST request to a URL.
     *
     * @param requestParameters Parameters to be used in the request. Mandatory.
     * @param postRequestParameters Parameters that define the behavior after the request is made.
     * @param configurationParameters Parameters to configure the behavior of the request.
     */
    virtual void post(std::variant<TRequestParameters<std::string>,
                                   TRequestParameters<nlohmann::json>,
                                   TRequestParameters<std::string_view>> requestParameters,
                      std::variant<TPostRequestParameters<const std::string&>, TPostRequestParameters<std::string&&>>
                          postRequestParameters,
                      ConfigurationParameters configurationParameters) = 0;

    /**
     * @brief Virtual method to send a GET request to a URL.
     *
     * @param requestParameters Parameters to be used in the request. Mandatory.
     * @param postRequestParameters Parameters that define the behavior after the request is made.
     * @param configurationParameters Parameters to configure the behavior of the request..
     */
    virtual void get(std::variant<TRequestParameters<std::string>,
                                  TRequestParameters<nlohmann::json>,
                                  TRequestParameters<std::string_view>> requestParameters,
                     std::variant<TPostRequestParameters<const std::string&>, TPostRequestParameters<std::string&&>>
                         postRequestParameters,
                     ConfigurationParameters configurationParameters) = 0;

    /**
     * @brief Virtual method to send a UPDATE request to a URL.
     *
     * @param requestParameters Parameters to be used in the request. Mandatory.
     * @param postRequestParameters Parameters that define the behavior after the request is made.
     * @param configurationParameters Parameters to configure the behavior of the request.
     */
    virtual void put(std::variant<TRequestParameters<std::string>,
                                  TRequestParameters<nlohmann::json>,
                                  TRequestParameters<std::string_view>> requestParameters,
                     std::variant<TPostRequestParameters<const std::string&>, TPostRequestParameters<std::string&&>>
                         postRequestParameters,
                     ConfigurationParameters configurationParameters) = 0;

    /**
     * @brief Virtual method to send a PATCH request to a URL.
     *
     * @param requestParameters Parameters to be used in the request. Mandatory.
     * @param postRequestParameters Parameters that define the behavior after the request is made.
     * @param configurationParameters Parameters to configure the behavior of the request.
     */
    virtual void patch(std::variant<TRequestParameters<std::string>,
                                    TRequestParameters<nlohmann::json>,
                                    TRequestParameters<std::string_view>> requestParameters,
                       std::variant<TPostRequestParameters<const std::string&>, TPostRequestParameters<std::string&&>>
                           postRequestParameters,
                       ConfigurationParameters configurationParameters) = 0;

    /**
     * @brief Virtual method to send a DELETE request to a URL.
     *
     * @param requestParameters Parameters to be used in the request. Mandatory.
     * @param postRequestParameters Parameters that define the behavior after the request is made.
     * @param configurationParameters Parameters to configure the behavior of the request.
     */
    virtual void delete_(std::variant<TRequestParameters<std::string>,
                                      TRequestParameters<nlohmann::json>,
                                      TRequestParameters<std::string_view>> requestParameters,
                         std::variant<TPostRequestParameters<const std::string&>, TPostRequestParameters<std::string&&>>
                             postRequestParameters,
                         ConfigurationParameters configurationParameters) = 0;
};

#endif // _URL_REQUEST_HPP
