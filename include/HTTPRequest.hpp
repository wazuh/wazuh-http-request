/*
 * Wazuh shared modules utils
 * Copyright (C) 2015, Wazuh Inc.
 * July 12, 2022.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation.
 */

#ifndef _HTTP_REQUEST_HPP
#define _HTTP_REQUEST_HPP

#include "IURLRequest.hpp"
#include <atomic>
#include <functional>
#include <nlohmann/json.hpp>
#include <string>
#include <unordered_set>

/**
 * @brief This class is an implementation of IURLRequest.
 * It provides a simple interface to perform HTTP requests.
 */
class HTTPRequest final : public IURLRequest
{
public:
    /**
     * @brief Returns the instance of the singleton class.
     * @return Instance of the singleton class.
     */
    static HTTPRequest& instance()
    {
        static HTTPRequest s_instance;
        return s_instance;
    }
    /**
     * @brief Performs an HTTP DOWNLOAD request.
     *
     * @param requestParameters Parameters to be used in the request. Mandatory.
     * @param postRequestParameters Parameters that define the behavior after the request is made.
     * @param configurationParameters Parameters to configure the behavior of the request.
     */
    void download(RequestParameters requestParameters,
                  PostRequestParameters postRequestParameters = {},
                  ConfigurationParameters configurationParameters = {});

    /**
     * @brief Performs an HTTP POST request.
     *
     * @param requestParameters Parameters to be used in the request. Mandatory.
     * @param postRequestParameters Parameters that define the behavior after the request is made.
     * @param configurationParameters Parameters to configure the behavior of the request.
     */
    void post(RequestParameters requestParameters,
              PostRequestParameters postRequestParameters = {},
              ConfigurationParameters configurationParameters = {});

    /**
     * @brief Performs an HTTP GET request.
     *
     * @param requestParameters Parameters to be used in the request. Mandatory.
     * @param postRequestParameters Parameters that define the behavior after the request is made.
     * @param configurationParameters Parameters to configure the behavior of the request.
     */
    void get(RequestParameters requestParameters,
             PostRequestParameters postRequestParameters = {},
             ConfigurationParameters configurationParameters = {});

    /**
     * @brief Performs an HTTP UPDATE request.
     *
     * @param requestParameters Parameters to be used in the request. Mandatory.
     * @param postRequestParameters Parameters that define the behavior after the request is made.
     * @param configurationParameters Parameters to configure the behavior of the request.
     */
    void put(RequestParameters requestParameters,
             PostRequestParameters postRequestParameters = {},
             ConfigurationParameters configurationParameters = {});

    /**
     * @brief Performs an HTTP PATCH request.
     *
     * @param requestParameters Parameters to be used in the request. Mandatory.
     * @param postRequestParameters Parameters that define the behavior after the request is made.
     * @param configurationParameters Parameters to configure the behavior of the request.
     */
    void patch(RequestParameters requestParameters,
               PostRequestParameters postRequestParameters = {},
               ConfigurationParameters configurationParameters = {});

    /**
     * @brief Performs an HTTP DELETE request.
     *
     * @param requestParameters Parameters to be used in the request. Mandatory.
     * @param postRequestParameters Parameters that define the behavior after the request is made.
     * @param configurationParameters Parameters to configure the behavior of the request.
     */
    void delete_(RequestParameters requestParameters,
                 PostRequestParameters postRequestParameters = {},
                 ConfigurationParameters configurationParameters = {});
};

#endif // _HTTP_REQUEST_HPP
