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

#ifndef _CURL_WRAPPER_HPP
#define _CURL_WRAPPER_HPP

#include "ICURLHandler.hpp"
#include "IRequestImplementator.hpp"
#include "IURLRequest.hpp"
#include "curl.h"
#include "curlHandlerCache.hpp"
#include "customDeleter.hpp"
#include <algorithm>
#include <atomic>
#include <map>
#include <memory>
#include <optional>
#include <stdexcept>
#include <string>

static const std::map<OPTION_REQUEST_TYPE, CURLoption> OPTION_REQUEST_TYPE_MAP = {
    {OPT_URL, CURLOPT_URL},
    {OPT_CAINFO, CURLOPT_CAINFO},
    {OPT_TIMEOUT_MS, CURLOPT_TIMEOUT_MS},
    {OPT_WRITEDATA, CURLOPT_WRITEDATA},
    {OPT_USERAGENT, CURLOPT_USERAGENT},
    {OPT_POSTFIELDS, CURLOPT_POSTFIELDS},
    {OPT_WRITEFUNCTION, CURLOPT_WRITEFUNCTION},
    {OPT_POSTFIELDSIZE, CURLOPT_POSTFIELDSIZE},
    {OPT_CUSTOMREQUEST, CURLOPT_CUSTOMREQUEST},
    {OPT_UNIX_SOCKET_PATH, CURLOPT_UNIX_SOCKET_PATH},
    {OPT_FAILONERROR, CURLOPT_FAILONERROR},
    {OPT_FOLLOW_REDIRECT, CURLOPT_FOLLOWLOCATION},
    {OPT_MAX_REDIRECTIONS, CURLOPT_MAXREDIRS},
    {OPT_VERIFYPEER, CURLOPT_SSL_VERIFYPEER},
    {OPT_SSL_CERT, CURLOPT_SSLCERT},
    {OPT_SSL_KEY, CURLOPT_SSLKEY},
    {OPT_BASIC_AUTH, CURLOPT_USERPWD},
    {OPT_ACCEPT_ENCODING, CURLOPT_ACCEPT_ENCODING},
};

auto constexpr MAX_REDIRECTIONS {20l};

/**
 * @brief This class is a wrapper of the curl library.
 */
class cURLWrapper final : public IRequestImplementator
{
private:
    using deleterCurlStringList = CustomDeleter<decltype(&curl_slist_free_all), curl_slist_free_all>;
    std::unique_ptr<curl_slist, deleterCurlStringList> m_curlHeaders;
    std::shared_ptr<ICURLHandler> m_curlHandler;

    struct ResponseData
    {
        double contentLength = 0;
        std::string& m_returnValue;
        ICURLHandler* m_curlHandler;
        size_t m_maxSize;
        bool m_maxSizeExceeded;
    };
    ResponseData m_response;
    bool m_followRedirects; ///< False when a redirection answer must be reported instead of followed.

    /// Whether @p statusCode asks the client to repeat the request at another location.
    static bool isRedirection(const long statusCode)
    {
        return statusCode == 301 || statusCode == 302 || statusCode == 303 || statusCode == 307 || statusCode == 308;
    }

    static size_t writeData(char* data, size_t size, size_t nmemb, void* userdata)
    {
        const auto response {static_cast<ResponseData*>(userdata)};
        const auto length {size * nmemb};

        // Returning less than 'length' makes libcurl abort the transfer. Nothing may throw from here: the exception
        // would unwind through libcurl's C frames.
        if (response->m_maxSize != 0 && length > response->m_maxSize - response->m_returnValue.size())
        {
            response->m_maxSizeExceeded = true;
            return 0;
        }

        try
        {
            if (response->contentLength == 0)
            {
                curl_easy_getinfo(response->m_curlHandler->getHandler().get(),
                                  CURLINFO_CONTENT_LENGTH_DOWNLOAD,
                                  &response->contentLength);
                if (response->contentLength > 0)
                {
                    auto reserveSize {static_cast<size_t>(response->contentLength)};
                    if (response->m_maxSize != 0)
                    {
                        reserveSize = std::min(reserveSize, response->m_maxSize);
                    }
                    response->m_returnValue.reserve(reserveSize);
                }
            }
            response->m_returnValue.append(data, length);
        }
        catch (...)
        {
            return 0;
        }
        return length;
    }

    /**
     * @brief Get the cURL Handler object.
     *
     * @param handlerType Type of the cURL handler. Default is 'SINGLE'.
     * @param shouldRun Flag used to interrupt the cURL handler.
     * @return std::shared_ptr<ICURLHandler>
     */
    std::shared_ptr<ICURLHandler> curlHandlerInit(CurlHandlerTypeEnum handlerType,
                                                  const std::atomic<bool>& shouldRun = true)
    {
        return cURLHandlerCache::instance().getCurlHandler(handlerType, shouldRun);
    }

public:
    /**
     * @brief Create a cURLWrapper.
     *
     * @param handlerType Type of the cURL handler. Default is 'SINGLE'.
     * @param shouldRun Flag used to interrupt the handler.
     * @param maxResponseSize Maximum size in bytes of the decoded response body. Zero means no limit.
     * @param acceptEncoding Value of CURLOPT_ACCEPT_ENCODING: empty = every built-in decoder (libcurl builds the
     * 'Accept-Encoding' list), std::nullopt = the option is not set (no header, no decoding), else sent verbatim.
     * @param followRedirects Value of CURLOPT_FOLLOWLOCATION: false delivers a 3xx answer as received.
     */
    cURLWrapper(std::string& returnValue,
                CurlHandlerTypeEnum handlerType = CurlHandlerTypeEnum::SINGLE,
                const std::atomic<bool>& shouldRun = true,
                const size_t maxResponseSize = 0,
                const std::optional<std::string>& acceptEncoding = std::string {},
                const bool followRedirects = true)
        : m_response {0, returnValue, nullptr, maxResponseSize, false}
        , m_followRedirects {followRedirects}
    {
        m_curlHandler = curlHandlerInit(handlerType, shouldRun);

        if (!m_curlHandler || !m_curlHandler->getHandler())
        {
            throw std::runtime_error("cURL initialization failed");
        }

        m_response.m_curlHandler = m_curlHandler.get();

        this->setOptionPtr(OPT_WRITEFUNCTION, reinterpret_cast<void*>(cURLWrapper::writeData));

        this->setOptionPtr(OPT_WRITEDATA, &m_response);

        // this->setOptionLong(OPT_FAILONERROR, 1l);

        // Note: OPT_FAILONERROR is intentionally NOT set. This option would cause cURL
        // to fail automatically on HTTP response codes >= 400, preventing us from
        // capturing the response body. We want to allow callers to handle HTTP errors
        // with full access to the server's response.

        // Set in both directions: a request that failed before execute() leaves its options on the cached handle.
        this->setOptionLong(OPT_FOLLOW_REDIRECT, followRedirects ? 1l : 0l);

        this->setOptionLong(OPT_MAX_REDIRECTIONS, MAX_REDIRECTIONS);

        // Cleared explicitly: a request that failed before execute() leaves its options on the cached handle.
        if (acceptEncoding)
        {
            this->setOptionString(OPT_ACCEPT_ENCODING, *acceptEncoding);
        }
        else
        {
            this->setOptionPtr(OPT_ACCEPT_ENCODING, nullptr);
        }
    }

    virtual ~cURLWrapper() = default;

    /**
     * @brief This method sets an option to the curl handler.
     * @param optIndex The option index.
     * @param ptr The option value.
     */
    void setOptionPtr(const OPTION_REQUEST_TYPE optIndex, void* ptr) override
    {
        auto ret = curl_easy_setopt(m_curlHandler->getHandler().get(), OPTION_REQUEST_TYPE_MAP.at(optIndex), ptr);

        if (ret != CURLE_OK)
        {
            throw std::runtime_error("cURL set option failed");
        }
    }

    /**
     * @brief This method sets an option to the curl handler.
     * @param optIndex The option index.
     * @param opt The option value.
     */
    void setOptionString(const OPTION_REQUEST_TYPE optIndex, const std::string& opt) override
    {
        auto ret =
            curl_easy_setopt(m_curlHandler->getHandler().get(), OPTION_REQUEST_TYPE_MAP.at(optIndex), opt.c_str());

        if (ret != CURLE_OK)
        {
            throw std::runtime_error("cURLWrapper::setOption() failed");
        }
    }

    /**
     * @brief This method sets an option to the curl handler.
     * @param optIndex The option index.
     * @param opt The option value.
     */
    void setOptionStringView(const OPTION_REQUEST_TYPE optIndex, std::string_view opt) override
    {
        auto ret =
            curl_easy_setopt(m_curlHandler->getHandler().get(), OPTION_REQUEST_TYPE_MAP.at(optIndex), opt.data());

        if (ret != CURLE_OK)
        {
            throw std::runtime_error("cURLWrapper::setOption() failed");
        }
    }

    /**
     * @brief This method sets an option to the curl handler.
     * @param optIndex The option index.
     * @param opt The option value.
     */
    void setOptionLong(const OPTION_REQUEST_TYPE optIndex, const long opt) override
    {
        auto ret = curl_easy_setopt(m_curlHandler->getHandler().get(), OPTION_REQUEST_TYPE_MAP.at(optIndex), opt);

        if (ret != CURLE_OK)
        {
            throw std::runtime_error("cURLWrapper::setOption() failed");
        }
    }

    /**
     * @brief This method adds an header to the curl handler.
     * @param header The header to be added.
     */
    void appendHeader(const std::string& header) override
    {
        if (!m_curlHeaders)
        {
            m_curlHeaders.reset(curl_slist_append(m_curlHeaders.get(), header.c_str()));
        }
        else
        {
            curl_slist_append(m_curlHeaders.get(), header.c_str());
        }
    }

    /**
     * @brief This method performs the request.
     */
    void execute() override
    {
        CURLcode setOptResult =
            curl_easy_setopt(m_curlHandler->getHandler().get(), CURLOPT_HTTPHEADER, m_curlHeaders.get());
        if (CURLE_OK != setOptResult)
        {
            throw std::runtime_error("cURLWrapper::execute() failed: Couldn't set HTTP headers");
        }

        try
        {
            m_curlHandler->execute();
        }
        catch (Curl::CurlException& ex)
        {
            if (m_response.m_maxSizeExceeded)
            {
                throw Curl::CurlException(std::string {RESPONSE_TOO_LARGE_MESSAGE_PREFIX} + " of " +
                                              std::to_string(m_response.m_maxSize) + " bytes",
                                          ex.responseCode());
            }

            // Note: m_returnValue contains the response body, even for errors. Could be empty if
            // the server didn't send any body.
            throw Curl::CurlException(ex.what(), ex.responseCode(), m_response.m_returnValue);
        }

        // A redirection that was not followed did not do what the caller asked: the request reached neither
        // the handler it was meant for nor the one it was sent on to. It is reported as a failure, with its
        // status, like the 4xx and 5xx answers.
        if (!m_followRedirects && isRedirection(m_curlHandler->lastResponseCode()))
        {
            throw Curl::CurlException(std::string {REDIRECTION_NOT_FOLLOWED_MESSAGE},
                                      m_curlHandler->lastResponseCode(),
                                      m_response.m_returnValue);
        }
    }
};

#endif // _CURL_WRAPPER_HPP
