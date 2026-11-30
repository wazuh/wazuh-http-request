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

#include "UNIXSocketRequest.hpp"
#include "factoryRequestImplemetator.hpp"
#include "urlRequest.hpp"
#include <string>

using wrapperType = cURLWrapper;
auto constexpr INTERNAL_ERROR_MESSAGE = "Internal error in HTTPRequest module.";

void UNIXSocketRequest::download(std::variant<TRequestParameters<std::string>,
                                              TRequestParameters<nlohmann::json>,
                                              TRequestParameters<std::string_view>> requestParameters,
                                 std::variant<TPostRequestParameters<const std::string&>,
                                              TPostRequestParameters<std::string&&>> postRequestParameters,
                                 ConfigurationParameters configurationParameters = {})
{
    // Post request parameters
    const auto& onError {std::visit([](auto&& arg) { return arg.onError; }, postRequestParameters)};
    const auto& outputFile {std::visit([](auto&& arg) { return arg.outputFile; }, postRequestParameters)};
    // Configuration parameters
    const auto& timeout {configurationParameters.timeout};
    const auto& userAgent {configurationParameters.userAgent};
    const auto& handlerType {configurationParameters.handlerType};
    const auto& shouldRun {configurationParameters.shouldRun};
    const auto& maxResponseSize {configurationParameters.maxResponseSize};
    const auto& acceptEncoding {configurationParameters.acceptEncoding};
    const auto& followRedirects {configurationParameters.followRedirects};

    try
    {
        std::string response;
        std::visit(
            [&](auto&& arg)
            {
                GetRequest::builder(
                    FactoryRequestWrapper<wrapperType>::create(
                        response, handlerType, shouldRun, maxResponseSize, acceptEncoding, followRedirects))
                    .url(arg.url.url(), arg.secureCommunication)
                    .unixSocketPath(arg.url.unixSocketPath())
                    .appendHeaders(arg.httpHeaders)
                    .timeout(timeout)
                    .userAgent(userAgent)
                    .outputFile(outputFile)
                    .execute();
            },
            requestParameters);
    }
    catch (const Curl::CurlException& ex)
    {
        if (onError)
        {
            onError(ex.what(), ex.responseCode(), ex.responseBody());
        }
        else
        {
            throw;
        }
    }
    catch (const std::exception& ex)
    {
        if (onError)
        {
            onError(ex.what(), NOT_USED, INTERNAL_ERROR_MESSAGE);
        }
        else
        {
            throw;
        }
    }
}

void UNIXSocketRequest::post(std::variant<TRequestParameters<std::string>,
                                          TRequestParameters<nlohmann::json>,
                                          TRequestParameters<std::string_view>> requestParameters,
                             std::variant<TPostRequestParameters<const std::string&>,
                                          TPostRequestParameters<std::string&&>> postRequestParameters,
                             ConfigurationParameters configurationParameters = {})
{
    // Post request parameters
    const auto& onError {std::visit([](auto&& arg) { return arg.onError; }, postRequestParameters)};
    const auto& outputFile {std::visit([](auto&& arg) { return arg.outputFile; }, postRequestParameters)};
    // Configuration parameters
    const auto& timeout {configurationParameters.timeout};
    const auto& userAgent {configurationParameters.userAgent};
    const auto& handlerType {configurationParameters.handlerType};
    const auto& shouldRun {configurationParameters.shouldRun};
    const auto& maxResponseSize {configurationParameters.maxResponseSize};
    const auto& acceptEncoding {configurationParameters.acceptEncoding};
    const auto& followRedirects {configurationParameters.followRedirects};

    try
    {
        std::string response;
        std::visit(
            [&](auto&& arg)
            {
                using T = std::decay_t<decltype(arg)>;
                if constexpr (std::is_same_v<T, TRequestParameters<std::string>>)
                {
                    auto req {PostRequest::builder(FactoryRequestWrapper<wrapperType>::create(
                        response, handlerType, shouldRun, maxResponseSize, acceptEncoding, followRedirects))};
                    req.url(arg.url.url(), arg.secureCommunication)
                        .unixSocketPath(arg.url.unixSocketPath())
                        .appendHeaders(arg.httpHeaders)
                        .timeout(timeout)
                        .userAgent(userAgent)
                        .template postData<const std::string&>(arg.data)
                        .outputFile(outputFile)
                        .execute();
                    std::visit(
                        [&](auto&& arg)
                        {
                            using Tb = std::decay_t<decltype(arg)>;
                            if constexpr (std::is_same_v<Tb, TPostRequestParameters<const std::string&>>)
                            {
                                arg.onSuccess(response);
                            }
                            else if constexpr (std::is_same_v<Tb, TPostRequestParameters<std::string&&>>)
                            {
                                arg.onSuccess(std::move(response));
                            }
                        },
                        postRequestParameters);
                }
                else if constexpr (std::is_same_v<T, TRequestParameters<std::string_view>>)
                {
                    auto req {PostRequest::builder(FactoryRequestWrapper<wrapperType>::create(
                        response, handlerType, shouldRun, maxResponseSize, acceptEncoding, followRedirects))};
                    req.url(arg.url.url(), arg.secureCommunication)
                        .unixSocketPath(arg.url.unixSocketPath())
                        .appendHeaders(arg.httpHeaders)
                        .timeout(timeout)
                        .userAgent(userAgent)
                        .template postData<std::string_view>(arg.data)
                        .outputFile(outputFile)
                        .execute();

                    std::visit(
                        [&](auto&& arg)
                        {
                            using Tb = std::decay_t<decltype(arg)>;
                            if constexpr (std::is_same_v<Tb, TPostRequestParameters<const std::string&>>)
                            {
                                arg.onSuccess(response);
                            }
                            else if constexpr (std::is_same_v<Tb, TPostRequestParameters<std::string&&>>)
                            {
                                arg.onSuccess(std::move(response));
                            }
                        },
                        postRequestParameters);
                }
                else if constexpr (std::is_same_v<T, TRequestParameters<nlohmann::json>>)
                {
                    const auto data = arg.data.dump();
                    auto req {PostRequest::builder(FactoryRequestWrapper<wrapperType>::create(
                        response, handlerType, shouldRun, maxResponseSize, acceptEncoding, followRedirects))};
                    req.url(arg.url.url(), arg.secureCommunication)
                        .unixSocketPath(arg.url.unixSocketPath())
                        .appendHeaders(arg.httpHeaders)
                        .timeout(timeout)
                        .userAgent(userAgent)
                        .template postData<const std::string&>(data)
                        .outputFile(outputFile)
                        .execute();

                    std::visit(
                        [&](auto&& arg)
                        {
                            using Tb = std::decay_t<decltype(arg)>;
                            if constexpr (std::is_same_v<Tb, TPostRequestParameters<const std::string&>>)
                            {
                                arg.onSuccess(response);
                            }
                            else if constexpr (std::is_same_v<Tb, TPostRequestParameters<std::string&&>>)
                            {
                                arg.onSuccess(std::move(response));
                            }
                        },
                        postRequestParameters);
                }
                else
                {
                    throw std::runtime_error("Invalid type");
                }
            },
            requestParameters);
    }
    catch (const Curl::CurlException& ex)
    {
        if (onError)
        {
            onError(ex.what(), ex.responseCode(), ex.responseBody());
        }
        else
        {
            throw;
        }
    }
    catch (const std::exception& ex)
    {
        if (onError)
        {
            onError(ex.what(), NOT_USED, INTERNAL_ERROR_MESSAGE);
        }
        else
        {
            throw;
        }
    }
}

void UNIXSocketRequest::get(std::variant<TRequestParameters<std::string>,
                                         TRequestParameters<nlohmann::json>,
                                         TRequestParameters<std::string_view>> requestParameters,
                            std::variant<TPostRequestParameters<const std::string&>,
                                         TPostRequestParameters<std::string&&>> postRequestParameters,
                            ConfigurationParameters configurationParameters = {})
{
    // Post request parameters
    const auto& onError {std::visit([](auto&& arg) { return arg.onError; }, postRequestParameters)};
    const auto& outputFile {std::visit([](auto&& arg) { return arg.outputFile; }, postRequestParameters)};
    // Configuration parameters
    const auto& timeout {configurationParameters.timeout};
    const auto& userAgent {configurationParameters.userAgent};
    const auto& handlerType {configurationParameters.handlerType};
    const auto& shouldRun {configurationParameters.shouldRun};
    const auto& maxResponseSize {configurationParameters.maxResponseSize};
    const auto& acceptEncoding {configurationParameters.acceptEncoding};
    const auto& followRedirects {configurationParameters.followRedirects};

    try
    {
        std::string response;
        std::visit(
            [&](auto&& arg)
            {
                auto req {GetRequest::builder(FactoryRequestWrapper<wrapperType>::create(
                    response, handlerType, shouldRun, maxResponseSize, acceptEncoding, followRedirects))};
                req.url(arg.url.url(), arg.secureCommunication)
                    .unixSocketPath(arg.url.unixSocketPath())
                    .appendHeaders(arg.httpHeaders)
                    .timeout(timeout)
                    .userAgent(userAgent)
                    .outputFile(outputFile)
                    .execute();

                std::visit(
                    [&](auto&& arg)
                    {
                        using Tb = std::decay_t<decltype(arg)>;
                        if constexpr (std::is_same_v<Tb, TPostRequestParameters<const std::string&>>)
                        {
                            arg.onSuccess(response);
                        }
                        else if constexpr (std::is_same_v<Tb, TPostRequestParameters<std::string&&>>)
                        {
                            arg.onSuccess(std::move(response));
                        }
                    },
                    postRequestParameters);
            },
            requestParameters);
    }
    catch (const Curl::CurlException& ex)
    {
        if (onError)
        {
            onError(ex.what(), ex.responseCode(), ex.responseBody());
        }
        else
        {
            throw;
        }
    }
    catch (const std::exception& ex)
    {
        if (onError)
        {
            onError(ex.what(), NOT_USED, INTERNAL_ERROR_MESSAGE);
        }
        else
        {
            throw;
        }
    }
}

void UNIXSocketRequest::put(std::variant<TRequestParameters<std::string>,
                                         TRequestParameters<nlohmann::json>,
                                         TRequestParameters<std::string_view>> requestParameters,
                            std::variant<TPostRequestParameters<const std::string&>,
                                         TPostRequestParameters<std::string&&>> postRequestParameters,
                            ConfigurationParameters configurationParameters = {})
{
    // Post request parameters
    const auto& onError {std::visit([](auto&& arg) { return arg.onError; }, postRequestParameters)};
    const auto& outputFile {std::visit([](auto&& arg) { return arg.outputFile; }, postRequestParameters)};
    // Configuration parameters
    const auto& timeout {configurationParameters.timeout};
    const auto& userAgent {configurationParameters.userAgent};
    const auto& handlerType {configurationParameters.handlerType};
    const auto& shouldRun {configurationParameters.shouldRun};
    const auto& maxResponseSize {configurationParameters.maxResponseSize};
    const auto& acceptEncoding {configurationParameters.acceptEncoding};
    const auto& followRedirects {configurationParameters.followRedirects};

    try
    {
        std::string response;
        std::visit(
            [&](auto&& arg)
            {
                using T = std::decay_t<decltype(arg)>;
                if constexpr (std::is_same_v<T, TRequestParameters<std::string>>)
                {
                    auto req {PutRequest::builder(FactoryRequestWrapper<wrapperType>::create(
                        response, handlerType, shouldRun, maxResponseSize, acceptEncoding, followRedirects))};
                    req.url(arg.url.url(), arg.secureCommunication)
                        .unixSocketPath(arg.url.unixSocketPath())
                        .appendHeaders(arg.httpHeaders)
                        .timeout(timeout)
                        .userAgent(userAgent)
                        .template postData<const std::string&>(arg.data)
                        .outputFile(outputFile)
                        .execute();

                    std::visit(
                        [&](auto&& arg)
                        {
                            using Tb = std::decay_t<decltype(arg)>;
                            if constexpr (std::is_same_v<Tb, TPostRequestParameters<const std::string&>>)
                            {
                                arg.onSuccess(response);
                            }
                            else if constexpr (std::is_same_v<Tb, TPostRequestParameters<std::string&&>>)
                            {
                                arg.onSuccess(std::move(response));
                            }
                        },
                        postRequestParameters);
                }
                else if constexpr (std::is_same_v<T, TRequestParameters<std::string_view>>)
                {
                    auto req {PutRequest::builder(FactoryRequestWrapper<wrapperType>::create(
                        response, handlerType, shouldRun, maxResponseSize, acceptEncoding, followRedirects))};
                    req.url(arg.url.url(), arg.secureCommunication)
                        .unixSocketPath(arg.url.unixSocketPath())
                        .appendHeaders(arg.httpHeaders)
                        .timeout(timeout)
                        .userAgent(userAgent)
                        .template postData<std::string_view>(arg.data)
                        .outputFile(outputFile)
                        .execute();

                    std::visit(
                        [&](auto&& arg)
                        {
                            using Tb = std::decay_t<decltype(arg)>;
                            if constexpr (std::is_same_v<Tb, TPostRequestParameters<const std::string&>>)
                            {
                                arg.onSuccess(response);
                            }
                            else if constexpr (std::is_same_v<Tb, TPostRequestParameters<std::string&&>>)
                            {
                                arg.onSuccess(std::move(response));
                            }
                        },
                        postRequestParameters);
                }
                else if constexpr (std::is_same_v<T, TRequestParameters<nlohmann::json>>)
                {
                    const auto data = arg.data.dump();
                    auto req {PutRequest::builder(FactoryRequestWrapper<wrapperType>::create(
                        response, handlerType, shouldRun, maxResponseSize, acceptEncoding, followRedirects))};
                    req.url(arg.url.url(), arg.secureCommunication)
                        .template postData<const std::string&>(data)
                        .unixSocketPath(arg.url.unixSocketPath())
                        .appendHeaders(arg.httpHeaders)
                        .timeout(timeout)
                        .userAgent(userAgent)
                        .outputFile(outputFile)
                        .execute();

                    std::visit(
                        [&](auto&& arg)
                        {
                            using Tb = std::decay_t<decltype(arg)>;
                            if constexpr (std::is_same_v<Tb, TPostRequestParameters<const std::string&>>)
                            {
                                arg.onSuccess(response);
                            }
                            else if constexpr (std::is_same_v<Tb, TPostRequestParameters<std::string&&>>)
                            {
                                arg.onSuccess(std::move(response));
                            }
                        },
                        postRequestParameters);
                }
                else
                {
                    throw std::runtime_error("Invalid type");
                }
            },
            requestParameters);
    }
    catch (const Curl::CurlException& ex)
    {
        if (onError)
        {
            onError(ex.what(), ex.responseCode(), ex.responseBody());
        }
        else
        {
            throw;
        }
    }
    catch (const std::exception& ex)
    {
        if (onError)
        {
            onError(ex.what(), NOT_USED, INTERNAL_ERROR_MESSAGE);
        }
        else
        {
            throw;
        }
    }
}

void UNIXSocketRequest::patch(std::variant<TRequestParameters<std::string>,
                                           TRequestParameters<nlohmann::json>,
                                           TRequestParameters<std::string_view>> requestParameters,
                              std::variant<TPostRequestParameters<const std::string&>,
                                           TPostRequestParameters<std::string&&>> postRequestParameters,
                              ConfigurationParameters configurationParameters = {})
{
    // Post request parameters
    const auto& onError {std::visit([](auto&& arg) { return arg.onError; }, postRequestParameters)};
    const auto& outputFile {std::visit([](auto&& arg) { return arg.outputFile; }, postRequestParameters)};
    // Configuration parameters
    const auto& timeout {configurationParameters.timeout};
    const auto& userAgent {configurationParameters.userAgent};
    const auto& handlerType {configurationParameters.handlerType};
    const auto& shouldRun {configurationParameters.shouldRun};
    const auto& maxResponseSize {configurationParameters.maxResponseSize};
    const auto& acceptEncoding {configurationParameters.acceptEncoding};
    const auto& followRedirects {configurationParameters.followRedirects};

    try
    {
        std::string response;
        std::visit(
            [&](auto&& arg)
            {
                using T = std::decay_t<decltype(arg)>;
                if constexpr (std::is_same_v<T, TRequestParameters<std::string>>)
                {
                    auto req {PatchRequest::builder(FactoryRequestWrapper<wrapperType>::create(
                        response, handlerType, shouldRun, maxResponseSize, acceptEncoding, followRedirects))};
                    req.url(arg.url.url(), arg.secureCommunication)
                        .unixSocketPath(arg.url.unixSocketPath())
                        .appendHeaders(arg.httpHeaders)
                        .timeout(timeout)
                        .userAgent(userAgent)
                        .template postData<const std::string&>(arg.data)
                        .outputFile(outputFile)
                        .execute();

                    std::visit(
                        [&](auto&& arg)
                        {
                            using Tb = std::decay_t<decltype(arg)>;
                            if constexpr (std::is_same_v<Tb, TPostRequestParameters<const std::string&>>)
                            {
                                arg.onSuccess(response);
                            }
                            else if constexpr (std::is_same_v<Tb, TPostRequestParameters<std::string&&>>)
                            {
                                arg.onSuccess(std::move(response));
                            }
                        },
                        postRequestParameters);
                }
                else if constexpr (std::is_same_v<T, TRequestParameters<std::string_view>>)
                {
                    auto req {PatchRequest::builder(FactoryRequestWrapper<wrapperType>::create(
                        response, handlerType, shouldRun, maxResponseSize, acceptEncoding, followRedirects))};
                    req.url(arg.url.url(), arg.secureCommunication)
                        .unixSocketPath(arg.url.unixSocketPath())
                        .appendHeaders(arg.httpHeaders)
                        .timeout(timeout)
                        .userAgent(userAgent)
                        .template postData<std::string_view>(arg.data)
                        .outputFile(outputFile)
                        .execute();

                    std::visit(
                        [&](auto&& arg)
                        {
                            using Tb = std::decay_t<decltype(arg)>;
                            if constexpr (std::is_same_v<Tb, TPostRequestParameters<const std::string&>>)
                            {
                                arg.onSuccess(response);
                            }
                            else if constexpr (std::is_same_v<Tb, TPostRequestParameters<std::string&&>>)
                            {
                                arg.onSuccess(std::move(response));
                            }
                        },
                        postRequestParameters);
                }
                else if constexpr (std::is_same_v<T, TRequestParameters<nlohmann::json>>)
                {
                    const auto data = arg.data.dump();
                    auto req {PatchRequest::builder(FactoryRequestWrapper<wrapperType>::create(
                        response, handlerType, shouldRun, maxResponseSize, acceptEncoding, followRedirects))};
                    req.url(arg.url.url(), arg.secureCommunication)
                        .unixSocketPath(arg.url.unixSocketPath())
                        .appendHeaders(arg.httpHeaders)
                        .timeout(timeout)
                        .userAgent(userAgent)
                        .template postData<const std::string&>(data)
                        .outputFile(outputFile)
                        .execute();

                    std::visit(
                        [&](auto&& arg)
                        {
                            using Tb = std::decay_t<decltype(arg)>;
                            if constexpr (std::is_same_v<Tb, TPostRequestParameters<const std::string&>>)
                            {
                                arg.onSuccess(response);
                            }
                            else if constexpr (std::is_same_v<Tb, TPostRequestParameters<std::string&&>>)
                            {
                                arg.onSuccess(std::move(response));
                            }
                        },
                        postRequestParameters);
                }
                else
                {
                    throw std::runtime_error("Invalid type");
                }
            },
            requestParameters);
    }
    catch (const Curl::CurlException& ex)
    {
        if (onError)
        {
            onError(ex.what(), ex.responseCode(), ex.responseBody());
        }
        else
        {
            throw;
        }
    }
    catch (const std::exception& ex)
    {
        if (onError)
        {
            onError(ex.what(), NOT_USED, INTERNAL_ERROR_MESSAGE);
        }
        else
        {
            throw;
        }
    }
}

void UNIXSocketRequest::delete_(std::variant<TRequestParameters<std::string>,
                                             TRequestParameters<nlohmann::json>,
                                             TRequestParameters<std::string_view>> requestParameters,
                                std::variant<TPostRequestParameters<const std::string&>,
                                             TPostRequestParameters<std::string&&>> postRequestParameters,
                                ConfigurationParameters configurationParameters = {})
{
    // Post request parameters
    const auto& onError {std::visit([](auto&& arg) { return arg.onError; }, postRequestParameters)};
    const auto& outputFile {std::visit([](auto&& arg) { return arg.outputFile; }, postRequestParameters)};
    // Configuration parameters
    const auto& timeout {configurationParameters.timeout};
    const auto& userAgent {configurationParameters.userAgent};
    const auto& handlerType {configurationParameters.handlerType};
    const auto& shouldRun {configurationParameters.shouldRun};
    const auto& maxResponseSize {configurationParameters.maxResponseSize};
    const auto& acceptEncoding {configurationParameters.acceptEncoding};
    const auto& followRedirects {configurationParameters.followRedirects};

    try
    {
        std::string response;
        std::visit(
            [&](auto&& arg)
            {
                using T = std::decay_t<decltype(arg)>;
                if constexpr (std::is_same_v<T, TRequestParameters<std::string>>)
                {
                    auto req {DeleteRequest::builder(FactoryRequestWrapper<wrapperType>::create(
                        response, handlerType, shouldRun, maxResponseSize, acceptEncoding, followRedirects))};
                    req.url(arg.url.url(), arg.secureCommunication)
                        .unixSocketPath(arg.url.unixSocketPath())
                        .appendHeaders(arg.httpHeaders)
                        .timeout(timeout)
                        .userAgent(userAgent)
                        .template postData<const std::string&>(arg.data)
                        .outputFile(outputFile)
                        .execute();

                    std::visit(
                        [&](auto&& arg)
                        {
                            using Tb = std::decay_t<decltype(arg)>;
                            if constexpr (std::is_same_v<Tb, TPostRequestParameters<const std::string&>>)
                            {
                                arg.onSuccess(response);
                            }
                            else if constexpr (std::is_same_v<Tb, TPostRequestParameters<std::string&&>>)
                            {
                                arg.onSuccess(std::move(response));
                            }
                        },
                        postRequestParameters);
                }
                else if constexpr (std::is_same_v<T, TRequestParameters<std::string_view>>)
                {
                    auto req {DeleteRequest::builder(FactoryRequestWrapper<wrapperType>::create(
                        response, handlerType, shouldRun, maxResponseSize, acceptEncoding, followRedirects))};
                    req.url(arg.url.url(), arg.secureCommunication)
                        .unixSocketPath(arg.url.unixSocketPath())
                        .appendHeaders(arg.httpHeaders)
                        .timeout(timeout)
                        .userAgent(userAgent)
                        .template postData<std::string_view>(arg.data)
                        .outputFile(outputFile)
                        .execute();

                    std::visit(
                        [&](auto&& arg)
                        {
                            using Tb = std::decay_t<decltype(arg)>;
                            if constexpr (std::is_same_v<Tb, TPostRequestParameters<const std::string&>>)
                            {
                                arg.onSuccess(response);
                            }
                            else if constexpr (std::is_same_v<Tb, TPostRequestParameters<std::string&&>>)
                            {
                                arg.onSuccess(std::move(response));
                            }
                        },
                        postRequestParameters);
                }
                else if constexpr (std::is_same_v<T, TRequestParameters<nlohmann::json>>)
                {
                    const auto data = arg.data.dump();
                    auto req {DeleteRequest::builder(FactoryRequestWrapper<wrapperType>::create(
                        response, handlerType, shouldRun, maxResponseSize, acceptEncoding, followRedirects))};
                    req.url(arg.url.url(), arg.secureCommunication)
                        .unixSocketPath(arg.url.unixSocketPath())
                        .template postData<const std::string&>(data)
                        .appendHeaders(arg.httpHeaders)
                        .timeout(timeout)
                        .userAgent(userAgent)
                        .outputFile(outputFile)
                        .execute();

                    std::visit(
                        [&](auto&& arg)
                        {
                            using Tb = std::decay_t<decltype(arg)>;
                            if constexpr (std::is_same_v<Tb, TPostRequestParameters<const std::string&>>)
                            {
                                arg.onSuccess(response);
                            }
                            else if constexpr (std::is_same_v<Tb, TPostRequestParameters<std::string&&>>)
                            {
                                arg.onSuccess(std::move(response));
                            }
                        },
                        postRequestParameters);
                }
                else
                {
                    throw std::runtime_error("Invalid type");
                }
            },
            requestParameters);
    }
    catch (const Curl::CurlException& ex)
    {
        if (onError)
        {
            onError(ex.what(), ex.responseCode(), ex.responseBody());
        }
        else
        {
            throw;
        }
    }
    catch (const std::exception& ex)
    {
        if (onError)
        {
            onError(ex.what(), NOT_USED, INTERNAL_ERROR_MESSAGE);
        }
        else
        {
            throw;
        }
    }
}
