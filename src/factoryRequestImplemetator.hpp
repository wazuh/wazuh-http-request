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

#ifndef _FACTORY_REQUEST_WRAPPER_HPP
#define _FACTORY_REQUEST_WRAPPER_HPP

#include "IRequestImplementator.hpp"
#include "curlWrapper.hpp"
#include <atomic>
#include <memory>
#include <optional>
#include <stdexcept>

/**
 * @brief This class is a factory for IRequestImplementator.
 * It provides a simple interface to create a IRequestImplementator.
 *
 * @tparam T Type of the response body.
 */
template<class Type>
class FactoryRequestWrapper final
{
public:
    /**
     * @brief Templatized factory pattern.
     */
    static std::shared_ptr<IRequestImplementator> create()
    {
        throw std::runtime_error("Request url initialization failed");
    }
};

/**
 * @brief This class is a specialization of FactoryRequestWrapper for cURLRequest.
 * It provides a simple interface to create a cURLRequest.
 *
 * @tparam T Type of the response body.
 */
template<>
class FactoryRequestWrapper<cURLWrapper> final
{
public:
    /**
     * @brief Create a cURLRequest with the corresponding CurlHandlerTypeEnum for the given enum.
     *
     * @param returnValue Reference to the string that will contain the response.
     * @param handlerType Type of the cURL handler. Default is 'SINGLE'.
     * @param shouldRun Flag used to interrupt the cURL handler.
     * @param maxResponseSize Maximum size in bytes of the decoded response body. Zero means no limit.
     * @param acceptEncoding Encodings to negotiate: empty = every built-in decoder, std::nullopt = none.
     * @param followRedirects Whether a redirection answer is followed.
     * @return A shared pointer to a cURLRequest.
     */
    static std::shared_ptr<IRequestImplementator> create(std::string& returnValue,
                                                         CurlHandlerTypeEnum handlerType = CurlHandlerTypeEnum::SINGLE,
                                                         const std::atomic<bool>& shouldRun = true,
                                                         const size_t maxResponseSize = 0,
                                                         std::optional<std::string> acceptEncoding = std::string {},
                                                         const bool followRedirects = true)
    {
        return std::make_shared<cURLWrapper>(
            returnValue, handlerType, shouldRun, maxResponseSize, std::move(acceptEncoding), followRedirects);
    }
};

#endif // _FACTORY_REQUEST_WRAPPER_HPP
