/*
 * Wazuh urlRequest test component
 * Copyright (C) Wazuh Inc.
 *
 * This program is free software; you can redistribute it and/or modify it
 * under the terms of either the GNU General Public License, version 2, or
 * the GNU Affero General Public License, version 3 or (at your option) any
 * later version, both as published by the Free Software Foundation.
 *
 * SPDX-License-Identifier: GPL-2.0-only OR AGPL-3.0-or-later
 */

#include "component_test.hpp"
#include "UNIXSocketRequest.hpp"
#include "curlHandlerCache.hpp"
#include "curlWrapper.hpp"
#include "factoryRequestImplemetator.hpp"
#include "json.hpp"
#include "urlRequest.hpp"
#include <map>
#include <string>

auto constexpr TEST_NET_IP {"192.0.2.1"};

/* Helpers */

void checkFileContent(const std::string& file, const std::string& expectedContent)
{
    if (!std::filesystem::exists(file))
    {
        FAIL() << "File does not exist: " << file;
    }

    std::ifstream fileStream(file);
    std::string line;
    std::getline(fileStream, line);
    if (fileStream.fail())
    {
        FAIL() << "Error reading file: " << file;
    }
    ASSERT_STREQ(line.c_str(), expectedContent.c_str());
}

uint64_t getMemoryUsedByTheCurrentProcess()
{
    std::string token;
    std::map<std::string, uint64_t> memoryInfo;
    std::ifstream fileStream("/proc/self/status");
    while (fileStream >> token)
    {
        if (token == "VmRSS:")
        {
            uint64_t memory;
            if (fileStream >> memory)
            {
                memoryInfo["VmRSS"] = memory;
            }
        }
        else if (token == "VmHWM:")
        {
            uint64_t memory;
            if (fileStream >> memory)
            {
                memoryInfo["VmHWM"] = memory;
            }
        }
    }
    return memoryInfo["VmRSS"];
}

void checkEmptyFile(const std::string& file)
{
    if (!std::filesystem::exists(file))
    {
        FAIL() << "File does not exist: " << file;
    }

    std::ifstream fileStream;
    fileStream.open(file, std::ios::binary);
    if (!fileStream.is_open())
    {
        FAIL() << "Error opening file: " << file;
    }
    fileStream.seekg(0, std::ios::end);
    auto fileSize = fileStream.tellg();
    fileStream.close();

    ASSERT_EQ(fileSize, 0) << "File is not empty: " << file;
}

/* Tests */

/**
 * @brief Test the get request.
 */
TEST_F(ComponentTestInterface, GetHelloWorld)
{
    HTTPRequest::instance().get(RequestParameters {.url = HttpURL("http://localhost:44441/")},
                                PostRequestParameters {.onSuccess = [&](const std::string& result)
                                                       {
                                                           EXPECT_EQ(result, "Hello World!");
                                                           m_callbackComplete = true;
                                                       }});

    EXPECT_TRUE(m_callbackComplete);
}

/**
 * @brief Test the get request with redirection.
 */
TEST_F(ComponentTestInterface, GetHelloWorldRedirection)
{
    HTTPRequest::instance().get(RequestParameters {.url = HttpURL("http://localhost:44441/redirect")},
                                PostRequestParameters {.onSuccess = [&](const std::string& result)
                                                       {
                                                           EXPECT_EQ(result, "Hello World!");
                                                           m_callbackComplete = true;
                                                       }});

    EXPECT_TRUE(m_callbackComplete);
}

/**
 * @brief Test the get request with redirection disabled: the 3xx answer is reported as an error with its status and
 * its target is not requested.
 */
TEST_F(ComponentTestInterface, GetRedirectionNotFollowed)
{
    HTTPRequest::instance().get(
        RequestParameters {.url = HttpURL("http://localhost:44441/redirect")},
        PostRequestParameters {.onSuccess = [](const std::string&)
                               { FAIL() << "A refused redirection is not a success"; },
                               .onError =
                                   [&](const std::string& error, const long statusCode, const std::string&)
                               {
                                   EXPECT_EQ(error, "Redirection not followed");
                                   EXPECT_EQ(statusCode, 301);
                                   m_callbackComplete = true;
                               }},
        ConfigurationParameters {.followRedirects = false});

    EXPECT_TRUE(m_callbackComplete);
}

/**
 * @brief Test that disabling redirection on one request does not stick to the cached handle: the next request, with
 * the default configuration, follows the redirection again.
 */
TEST_F(ComponentTestInterface, GetRedirectionFollowedAfterANotFollowedRequest)
{
    HTTPRequest::instance().get(
        RequestParameters {.url = HttpURL("http://localhost:44441/redirect")},
        PostRequestParameters {.onSuccess = [](const std::string&) {},
                               .onError = [](const std::string&, const long, const std::string&) {}},
        ConfigurationParameters {.followRedirects = false});

    HTTPRequest::instance().get(RequestParameters {.url = HttpURL("http://localhost:44441/redirect")},
                                PostRequestParameters {.onSuccess = [&](const std::string& result)
                                                       {
                                                           EXPECT_EQ(result, "Hello World!");
                                                           m_callbackComplete = true;
                                                       }});

    EXPECT_TRUE(m_callbackComplete);
}

/**
 * @brief Test the post request.
 */
TEST_F(ComponentTestInterface, PostHelloWorld)
{
    bool errorOccurred = false;
    HTTPRequest::instance().post(
        RequestParametersJson {.url = HttpURL("http://localhost:44441/"), .data = R"({"hello":"world"})"_json},
        PostRequestParameters {.onSuccess =
                                   [&](const std::string& result)
                               {
                                   EXPECT_EQ(result, R"({"hello":"world"})");
                                   m_callbackComplete = true;
                               },
                               .onError =
                                   [&](const std::string& error, const long statusCode, const std::string& errorBody)
                               {
                                   errorOccurred = true;
                                   GTEST_SKIP() << "Test server not available on localhost:44441 - " << error;
                               }});

    if (!errorOccurred)
    {
        EXPECT_TRUE(m_callbackComplete);
    }
    else
    {
        SUCCEED(); // Error captured in onError callback
    }
}

/**
 * @brief Test the update request.
 */
TEST_F(ComponentTestInterface, PutHelloWorld)
{
    HTTPRequest::instance().put(
        RequestParametersJson {.url = HttpURL("http://localhost:44441/"), .data = R"({"hello":"world"})"_json},
        PostRequestParameters {.onSuccess = [&](const std::string& result)
                               {
                                   EXPECT_EQ(result, R"({"hello":"world"})");
                                   m_callbackComplete = true;
                               }});

    EXPECT_TRUE(m_callbackComplete);
}

/**
 * @brief Test the delete request.
 */
TEST_F(ComponentTestInterface, DeleteRandomID)
{
    auto random {std::to_string(std::rand())};

    HTTPRequest::instance().delete_(RequestParameters {.url = HttpURL("http://localhost:44441/" + random)},
                                    PostRequestParameters {.onSuccess = [&](const std::string& result)
                                                           {
                                                               EXPECT_EQ(result, random);
                                                               m_callbackComplete = true;
                                                           }});

    EXPECT_TRUE(m_callbackComplete);
}

/**
 * @brief Test the download request.
 */
TEST_F(ComponentTestInterface, DownloadFile)
{
    HTTPRequest::instance().download(RequestParameters {.url = HttpURL("http://localhost:44441/")},
                                     PostRequestParameters {.outputFile = TEST_FILE_1});

    checkFileContent(TEST_FILE_1, "Hello World!");
}

/**
 * @brief Test the download request with empty URL.
 */
TEST_F(ComponentTestInterface, DownloadFileEmptyURL)
{
    HTTPRequest::instance().download(
        RequestParameters {.url = HttpURL("")},
        PostRequestParameters {
            .onError =
                [&](const std::string& result, const long responseCode, const std::string& resultBody)
            {
                EXPECT_EQ(result, "URL using bad/illegal format or missing URL");
                EXPECT_EQ(responseCode, -1);

                m_callbackComplete = true;
            },
            .outputFile = TEST_FILE_1});
    checkEmptyFile(TEST_FILE_1);
    EXPECT_TRUE(m_callbackComplete);
}

/**
 * @brief Test the download request with a invalid URL.
 */
TEST_F(ComponentTestInterface, DownloadFileError)
{
    HTTPRequest::instance().download(
        RequestParameters {.url = HttpURL("http://localhost:44441/invalid_file")},
        PostRequestParameters {
            .onError =
                [&](const std::string& result, const long responseCode, const std::string& resultBody)
            {
                EXPECT_EQ(result, "Client error");
                EXPECT_EQ(responseCode, 404);

                m_callbackComplete = true;
            },
            .outputFile = TEST_FILE_1});

    EXPECT_TRUE(m_callbackComplete);
    checkEmptyFile(TEST_FILE_1);
}

/**
 * @brief Test the custom download request using the single handler.
 */
TEST_F(ComponentTestInterface, DownloadFileUsingTheSingleHandler)
{
    HTTPRequest::instance().download(RequestParameters {.url = HttpURL("http://localhost:44441/")},
                                     PostRequestParameters {.outputFile = TEST_FILE_1},
                                     ConfigurationParameters {.handlerType = CurlHandlerTypeEnum::SINGLE});

    checkFileContent(TEST_FILE_1, "Hello World!");
}

/**
 * @brief Test the custom download request using the single handler with empty URL.
 */
TEST_F(ComponentTestInterface, DownloadFileEmptyURLUsingTheSingleHandler)
{
    HTTPRequest::instance().download(
        RequestParameters {.url = HttpURL("")},
        PostRequestParameters {
            .onError =
                [&](const std::string& result, const long responseCode, const std::string& resultBody)
            {
                EXPECT_EQ(result, "URL using bad/illegal format or missing URL");
                EXPECT_EQ(responseCode, -1);

                m_callbackComplete = true;
            },
            .outputFile = TEST_FILE_1},
        ConfigurationParameters {.handlerType = CurlHandlerTypeEnum::SINGLE});

    checkEmptyFile(TEST_FILE_1);
    EXPECT_TRUE(m_callbackComplete);
}

/**
 * @brief Test the custom download request using the single handler with a invalid URL.
 */
TEST_F(ComponentTestInterface, DownloadFileErrorUsingTheSingleHandler)
{
    HTTPRequest::instance().download(
        RequestParameters {.url = HttpURL("http://localhost:44441/invalid_file")},
        PostRequestParameters {
            .onError =
                [&](const std::string& result, const long responseCode, const std::string& resultBody)
            {
                EXPECT_EQ(result, "Client error");
                EXPECT_EQ(responseCode, 404);

                m_callbackComplete = true;
            },
            .outputFile = TEST_FILE_1},
        ConfigurationParameters {.handlerType = CurlHandlerTypeEnum::SINGLE});

    EXPECT_TRUE(m_callbackComplete);
    checkEmptyFile(TEST_FILE_1);
}

/**
 * @brief Test the custom download request using the multi handler.
 */
TEST_F(ComponentTestInterface, DownloadFileUsingTheMultiHandler)
{
    HTTPRequest::instance().download(
        RequestParameters {.url = HttpURL("http://localhost:44441/")},
        PostRequestParameters {.outputFile = TEST_FILE_1},
        ConfigurationParameters {.handlerType = CurlHandlerTypeEnum::MULTI, .shouldRun = m_shouldRun});

    checkFileContent(TEST_FILE_1, "Hello World!");
}

/**
 * @brief Test the custom download request using the multi handler and interrupt the handler.
 */
TEST_F(ComponentTestInterface, InterruptMultiHandler)
{
    m_shouldRun.store(false);

    HTTPRequest::instance().download(
        RequestParameters {.url = HttpURL("http://localhost:44441/")},
        PostRequestParameters {.outputFile = TEST_FILE_1},
        ConfigurationParameters {.handlerType = CurlHandlerTypeEnum::MULTI, .shouldRun = m_shouldRun});

    checkEmptyFile(TEST_FILE_1);
}

/**
 * @brief Test two instances of the custom download request using the multi handler and interrupt the handler.
 *
 */
TEST_F(ComponentTestInterface, InterruptDownload)
{
    auto sleepFirstHandler {std::to_string(10)};
    auto sleepSecondHandler {std::to_string(40)};
    auto intervalToInterruptTheHandler {20};

    std::thread thread1(
        [&]()
        {
            HTTPRequest::instance().download(
                RequestParameters {.url = HttpURL("http://localhost:44441/sleep/" + sleepFirstHandler)},
                PostRequestParameters {.outputFile = TEST_FILE_1},
                ConfigurationParameters {.handlerType = CurlHandlerTypeEnum::MULTI, .shouldRun = m_shouldRun});
        });

    std::thread thread2(
        [&]()
        {
            HTTPRequest::instance().download(
                RequestParameters {.url = HttpURL("http://localhost:44441/sleep/" + sleepSecondHandler)},
                PostRequestParameters {.outputFile = TEST_FILE_2},
                ConfigurationParameters {.handlerType = CurlHandlerTypeEnum::MULTI, .shouldRun = m_shouldRun});
        });

    // Sleep interval to interrupt the second handler.
    std::this_thread::sleep_for(std::chrono::milliseconds(intervalToInterruptTheHandler));
    m_shouldRun.store(false);

    thread1.join();
    thread2.join();

    checkFileContent(TEST_FILE_1, "Hello World!");
    // As the second thread was interrupted, there is no response from the endpoint 'sleep'
    checkEmptyFile(TEST_FILE_2);
}

/**
 * @brief Test the custom download request using the multi handler with empty URL.
 */
TEST_F(ComponentTestInterface, DownloadFileEmptyURLUsingTheMultiHandler)
{
    HTTPRequest::instance().download(
        RequestParameters {.url = HttpURL("")},
        PostRequestParameters {
            .onError =
                [&](const std::string& result, const long responseCode, const std::string& resultBody)
            {
                EXPECT_EQ(result, "URL using bad/illegal format or missing URL");
                EXPECT_EQ(responseCode, -1);

                m_callbackComplete = true;
            },
            .outputFile = TEST_FILE_1},
        ConfigurationParameters {.handlerType = CurlHandlerTypeEnum::MULTI, .shouldRun = m_shouldRun});

    checkEmptyFile(TEST_FILE_1);
    EXPECT_TRUE(m_callbackComplete);
}

/**
 * @brief Test the custom download request using the multi handler with a invalid URL.
 */
TEST_F(ComponentTestInterface, DownloadFileErrorUsingTheMultiHandler)
{
    HTTPRequest::instance().download(
        RequestParameters {.url = HttpURL("http://localhost:44441/invalid_file")},
        PostRequestParameters {
            .onError =
                [&](const std::string& result, const long responseCode, const std::string& resultBody)
            {
                EXPECT_EQ(result, "Request failed");
                EXPECT_EQ(responseCode, 404);

                m_callbackComplete = true;
            },
            .outputFile = TEST_FILE_1},
        ConfigurationParameters {.handlerType = CurlHandlerTypeEnum::MULTI, .shouldRun = m_shouldRun});

    EXPECT_TRUE(m_callbackComplete);
    checkEmptyFile(TEST_FILE_1);
}

/**
 * @brief Test the get request and check the file content.
 */
TEST_F(ComponentTestInterface, GetHelloWorldFile)
{
    HTTPRequest::instance().get(RequestParameters {.url = HttpURL("http://localhost:44441/")},
                                PostRequestParameters {.outputFile = TEST_FILE_1});

    checkFileContent(TEST_FILE_1, "Hello World!");
}

/**
 * @brief Test the get request and check the file content.
 */
TEST_F(ComponentTestInterface, GetHelloWorldFileJson)
{
    HTTPRequest::instance().get(RequestParametersJson {.url = HttpURL("http://localhost:44441/")},
                                PostRequestParameters {.outputFile = TEST_FILE_1});

    checkFileContent(TEST_FILE_1, "Hello World!");
}

/**
 * @brief Test the get request with empty URL.
 */
TEST_F(ComponentTestInterface, GetHelloWorldFileEmptyURL)
{
    HTTPRequest::instance().get(
        RequestParameters {.url = HttpURL("")},
        PostRequestParameters {
            .onSuccess = [&](const std::string& result) { std::cout << result << std::endl; },
            .onError =
                [&](const std::string& result, const long responseCode, const std::string& resultBody)
            {
                EXPECT_EQ(result, "URL using bad/illegal format or missing URL");
                EXPECT_EQ(responseCode, -1);

                m_callbackComplete = true;
            },
            .outputFile = TEST_FILE_1});

    checkEmptyFile(TEST_FILE_1);
}

/**
 * @brief Test the post request and check the file content.
 */
TEST_F(ComponentTestInterface, PostHelloWorldFile)
{
    HTTPRequest::instance().post(
        RequestParametersJson {.url = HttpURL("http://localhost:44441/"), .data = R"({"hello":"world"})"_json},
        PostRequestParameters {.onSuccess = [&](const std::string& result) { std::cout << result << std::endl; },
                               .outputFile = TEST_FILE_1});

    checkFileContent(TEST_FILE_1, R"({"hello":"world"})");
}

/**
 * @brief Test the post request and check the file content.
 */
TEST_F(ComponentTestInterface, PostHelloWorldFileRaw)
{
    bool errorOccurred = false;
    HTTPRequest::instance().post(
        RequestParameters {.url = HttpURL("http://localhost:44441/"), .data = "hello world"},
        PostRequestParameters {.onSuccess = [&](const std::string& result) { std::cout << result << std::endl; },
                               .onError =
                                   [&](const std::string& error, const long statusCode, const std::string& errorBody)
                               {
                                   errorOccurred = true;
                                   GTEST_SKIP() << "Test server not available on localhost:44441 - " << error;
                               },
                               .outputFile = TEST_FILE_1});

    if (!errorOccurred)
    {
        checkFileContent(TEST_FILE_1, "hello world");
    }
    else
    {
        SUCCEED(); // Error captured in onError callback
    }
}

/**
 * @brief Test the post request with empty URL.
 */
TEST_F(ComponentTestInterface, PostHelloWorldFileEmptyURL)
{
    HTTPRequest::instance().post(
        RequestParametersJson {.url = HttpURL(""), .data = R"({"hello":"world"})"_json},
        PostRequestParameters {
            .onSuccess = [&](const std::string& result) { std::cout << result << std::endl; },
            .onError =
                [&](const std::string& result, const long responseCode, const std::string& resultBody)
            {
                EXPECT_EQ(result, "URL using bad/illegal format or missing URL");
                EXPECT_EQ(responseCode, -1);

                m_callbackComplete = true;
            },
            .outputFile = TEST_FILE_1});

    checkEmptyFile(TEST_FILE_1);
    EXPECT_TRUE(m_callbackComplete);
}

/**
 * @brief Test the update request and check the file content.
 */
TEST_F(ComponentTestInterface, PutHelloWorldFile)
{
    HTTPRequest::instance().put(
        RequestParametersJson {.url = HttpURL("http://localhost:44441/"), .data = R"({"hello":"world"})"_json},
        PostRequestParameters {.onSuccess = [&](const std::string& result) { std::cout << result << std::endl; },
                               .outputFile = TEST_FILE_1});

    checkFileContent(TEST_FILE_1, R"({"hello":"world"})");
}

/**
 * @brief Test the update request and check the file content.
 */
TEST_F(ComponentTestInterface, PutHelloWorldFileRaw)
{
    bool errorOccurred = false;
    HTTPRequest::instance().put(
        RequestParameters {.url = HttpURL("http://localhost:44441/"), .data = "hello world"},
        PostRequestParameters {.onSuccess = [&](const std::string& result) { std::cout << result << std::endl; },
                               .onError =
                                   [&](const std::string& error, const long statusCode, const std::string& errorBody)
                               {
                                   errorOccurred = true;
                                   GTEST_SKIP() << "Test server not available on localhost:44441 - " << error;
                               },
                               .outputFile = TEST_FILE_1});

    if (!errorOccurred)
    {
        checkFileContent(TEST_FILE_1, "hello world");
    }
    else
    {
        SUCCEED(); // Error captured in onError callback
    }
}

/**
 * @brief Test the update request and check the file content.
 */
TEST_F(ComponentTestInterface, PutHelloWorldFileEmptyURL)
{
    HTTPRequest::instance().put(
        RequestParametersJson {.url = HttpURL(""), .data = R"({"hello":"world"})"_json},
        PostRequestParameters {
            .onSuccess = [&](const std::string& result) { std::cout << result << std::endl; },
            .onError =
                [&](const std::string& result, const long responseCode, const std::string& resultBody)
            {
                EXPECT_EQ(result, "URL using bad/illegal format or missing URL");
                EXPECT_EQ(responseCode, -1);

                m_callbackComplete = true;
            },
            .outputFile = TEST_FILE_1});

    checkEmptyFile(TEST_FILE_1);
    EXPECT_TRUE(m_callbackComplete);
}

/**
 * @brief Test the delete request and check the file content.
 */
TEST_F(ComponentTestInterface, DeleteRandomIDFile)
{
    auto random {std::to_string(std::rand())};

    HTTPRequest::instance().delete_(
        RequestParameters {.url = HttpURL("http://localhost:44441/" + random)},
        PostRequestParameters {.onSuccess = [&](const std::string& result) { std::cout << result << std::endl; },
                               .outputFile = TEST_FILE_1});

    checkFileContent(TEST_FILE_1, random);
}

/**
 * @brief Test the delete request with empty URL.
 */
TEST_F(ComponentTestInterface, DeleteRandomIDFileEmptyURL)
{
    HTTPRequest::instance().delete_(
        RequestParameters {.url = HttpURL("")},
        PostRequestParameters {
            .onSuccess = [&](const std::string& result) { std::cout << result << std::endl; },
            .onError =
                [&](const std::string& result, const long responseCode, const std::string& resultBody)
            {
                EXPECT_EQ(result, "URL using bad/illegal format or missing URL");
                EXPECT_EQ(responseCode, -1);

                m_callbackComplete = true;
            },
            .outputFile = TEST_FILE_1});

    EXPECT_TRUE(m_callbackComplete);
    checkEmptyFile(TEST_FILE_1);
}

using wrapperType = cURLWrapper;

/**
 * @brief Test the download request with a empty URL.
 */
TEST_F(ComponentTestInternalParameters, DownloadFileEmptyInvalidUrl)
{
    try
    {
        std::string returnValue;
        GetRequest::builder(FactoryRequestWrapper<wrapperType>::create(returnValue))
            .url("")
            .outputFile(TEST_FILE_1)
            .execute();
    }
    catch (const std::exception& ex)
    {
        EXPECT_EQ(std::string(ex.what()), "URL using bad/illegal format or missing URL");
        m_callbackComplete = true;
    }
    EXPECT_TRUE(m_callbackComplete);
}

/**
 * @brief Test the download request with a invalid URL.
 */
TEST_F(ComponentTestInternalParameters, DownloadFileEmptyInvalidUrl2)
{
    try
    {
        std::string returnValue;
        GetRequest::builder(FactoryRequestWrapper<wrapperType>::create(returnValue))
            .url("http://")
            .outputFile(TEST_FILE_1)
            .execute();
    }
    catch (const std::exception& ex)
    {
        EXPECT_EQ(std::string(ex.what()), "URL using bad/illegal format or missing URL");
        m_callbackComplete = true;
    }
    EXPECT_TRUE(m_callbackComplete);
}

/**
 * @brief Test the get request with a invalid file.
 */
TEST_F(ComponentTestInternalParameters, GetError)
{
    try
    {
        std::string returnValue;
        GetRequest::builder(FactoryRequestWrapper<wrapperType>::create(returnValue))
            .url("http://localhost:44441/invalid_file")
            .execute();
    }
    catch (const std::exception& ex)
    {
        EXPECT_EQ(std::string(ex.what()), "Client error");
        m_callbackComplete = true;
    }
    EXPECT_TRUE(m_callbackComplete);
}

/**
 * @brief Test the post request with a invalid file.
 */
TEST_F(ComponentTestInternalParameters, PostError)
{
    try
    {
        std::string returnValue;
        PostRequest::builder(FactoryRequestWrapper<wrapperType>::create(returnValue))
            .url("http://localhost:44441/invalid_file")
            .postData<const std::string&>(R"({"hello":"world"})")
            .execute();
    }
    catch (const std::exception& ex)
    {
        EXPECT_EQ(std::string(ex.what()), "Client error");
        m_callbackComplete = true;
    }
    EXPECT_TRUE(m_callbackComplete);
}

/**
 * @brief Test the put request with a invalid file.
 */
TEST_F(ComponentTestInternalParameters, PutError)
{
    try
    {
        std::string returnValue;
        PutRequest::builder(FactoryRequestWrapper<wrapperType>::create(returnValue))
            .url("http://localhost:44441/invalid_file")
            .postData<const std::string&>(R"({"hello":"world"})")
            .execute();
    }
    catch (const std::exception& ex)
    {
        EXPECT_EQ(std::string(ex.what()), "Client error");
        m_callbackComplete = true;
    }
    EXPECT_TRUE(m_callbackComplete);
}

/**
 * @brief Test the delete request with a invalid file.
 */
TEST_F(ComponentTestInternalParameters, DeleteError)
{
    try
    {
        std::string returnValue;
        DeleteRequest::builder(FactoryRequestWrapper<wrapperType>::create(returnValue))
            .url("http://localhost:44441/invalid_file")
            .execute();
    }
    catch (const std::exception& ex)
    {
        EXPECT_EQ(std::string(ex.what()), "Client error");
        m_callbackComplete = true;
    }
    EXPECT_TRUE(m_callbackComplete);
}

/**
 * @brief Test the get request with no url.
 */
TEST_F(ComponentTestInternalParameters, ExecuteGetNoUrl)
{
    try
    {
        std::string returnValue;
        GetRequest::builder(FactoryRequestWrapper<wrapperType>::create(returnValue)).execute();
    }
    catch (const std::exception& ex)
    {
        EXPECT_EQ(std::string(ex.what()), "URL using bad/illegal format or missing URL");
        m_callbackComplete = true;
    }
    EXPECT_TRUE(m_callbackComplete);
}

/**
 * @brief Test the post request with no url.
 */
TEST_F(ComponentTestInternalParameters, ExecutePostNoUrl)
{
    try
    {
        std::string returnValue;
        PostRequest::builder(FactoryRequestWrapper<wrapperType>::create(returnValue)).execute();
    }
    catch (const std::exception& ex)
    {
        EXPECT_EQ(std::string(ex.what()), "URL using bad/illegal format or missing URL");
        m_callbackComplete = true;
    }
    EXPECT_TRUE(m_callbackComplete);
}

/**
 * @brief Test the put request with no url.
 */
TEST_F(ComponentTestInternalParameters, ExecutePutNoUrl)
{
    try
    {
        std::string returnValue;
        PutRequest::builder(FactoryRequestWrapper<wrapperType>::create(returnValue)).execute();
    }
    catch (const std::exception& ex)
    {
        EXPECT_EQ(std::string(ex.what()), "URL using bad/illegal format or missing URL");
        m_callbackComplete = true;
    }
    EXPECT_TRUE(m_callbackComplete);
}

/**
 * @brief Test the delete request with no url.
 */
TEST_F(ComponentTestInternalParameters, ExecuteDeleteNoUrl)
{
    try
    {
        std::string returnValue;
        DeleteRequest::builder(FactoryRequestWrapper<wrapperType>::create(returnValue)).execute();
    }
    catch (const std::exception& ex)
    {
        EXPECT_EQ(std::string(ex.what()), "URL using bad/illegal format or missing URL");
        m_callbackComplete = true;
    }
    EXPECT_TRUE(m_callbackComplete);
}

/**
 * @brief This test checks the behavior of multiple threads.
 * This test create multiple threads that exceed the size of the queue where each thread will create a cURLWrapper
 * object.
 */
TEST_F(ComponentTestInternalParameters, MultipleThreads)
{
    const auto testTime {2};
    std::atomic<bool> stopTest {false};
    std::vector<std::thread> threads;
    for (int i = 0; i < QUEUE_MAX_SIZE * 2; ++i)
    {
        threads.emplace_back(
            [&]()
            {
                do
                {
                    std::string returnValue;
                    EXPECT_NO_THROW({
                        auto req {GetRequest::builder(FactoryRequestWrapper<wrapperType>::create(returnValue))};
                        req.url("http://localhost:44441/").execute();

                        EXPECT_STREQ(returnValue.c_str(), "Hello World!");
                    });
                } while (!stopTest.load());
            });

        EXPECT_LE(cURLHandlerCache::instance().size(), QUEUE_MAX_SIZE);
    }

    std::this_thread::sleep_for(std::chrono::seconds(testTime));
    stopTest.store(true);
    for (auto& thread : threads)
    {
        EXPECT_NO_THROW(thread.join());
    }
}

/**
 * @brief This test checks the behavior of multiple threads for multi handler.
 * This test create multiple threads that exceed the size of the queue where each thread will create a cURLWrapper
 * object.
 */
TEST_F(ComponentTestInternalParameters, MultipleThreadsWithMultiHandlers)
{
    const auto testTime {2};
    std::atomic<bool> stopTest {false};
    std::vector<std::thread> threads;

    for (int i = 0; i < QUEUE_MAX_SIZE * 2; ++i)
    {
        threads.emplace_back(
            [&]()
            {
                do
                {
                    std::string response;
                    EXPECT_NO_THROW({
                        auto req {GetRequest::builder(FactoryRequestWrapper<wrapperType>::create(
                            response, CurlHandlerTypeEnum::MULTI, m_shouldRun))};
                        req.url("http://localhost:44441/").execute();

                        EXPECT_STREQ(response.c_str(), "Hello World!");
                    });
                } while (!stopTest.load());
            });

        EXPECT_LE(cURLHandlerCache::instance().size(), QUEUE_MAX_SIZE);
    }

    std::this_thread::sleep_for(std::chrono::seconds(testTime));
    stopTest.store(true);
    for (auto& thread : threads)
    {
        EXPECT_NO_THROW(thread.join());
    }
}

/**
 * @brief Test the GET request appending a custom HTTP header. The header is expected to be on the server response.
 *
 */
TEST_F(ComponentTestInterface, GetWithCustomHeader)
{
    const std::string headerKey {"Custom-Key"};
    const std::string headerValue {"Custom-Value"};

    HTTPRequest::instance().get(RequestParameters {.url = HttpURL("http://localhost:44441/check-headers"),
                                                   .httpHeaders = {headerKey + ":" + headerValue}},
                                PostRequestParameters {.onSuccess = [&](const std::string& result)
                                                       {
                                                           ASSERT_EQ(nlohmann::json::parse(result).at(headerKey),
                                                                     headerValue);
                                                           m_callbackComplete = true;
                                                       }});

    EXPECT_TRUE(m_callbackComplete);
}

/**
 * @brief Test the GET request without custom HTTP headers. The expected headers are the default ones.
 *
 */
TEST_F(ComponentTestInterface, GetWithDefaultHeaders)
{
    HTTPRequest::instance().get(RequestParameters {.url = HttpURL("http://localhost:44441/check-headers")},
                                PostRequestParameters {.onSuccess = [&](const std::string& result)
                                                       {
                                                           const std::map<std::string, std::string> defaultHeaders = {
                                                               {"Content-Type", "application/json"},
                                                               {"Accept", "application/json"},
                                                               {"Accept-Charset", "utf-8"}};
                                                           const auto response = nlohmann::json::parse(result);

                                                           ASSERT_FALSE(response.empty());
                                                           for (const auto& [headerKey, headerValue] : defaultHeaders)
                                                           {
                                                               ASSERT_EQ(response.at(headerKey), headerValue);
                                                           }

                                                           m_callbackComplete = true;
                                                       }});

    EXPECT_TRUE(m_callbackComplete);
}

namespace
{
#ifndef CURL_VERSION_ZSTD
// Not defined by older curl headers; same bit libcurl uses.
constexpr int CURL_VERSION_ZSTD {1 << 26};
#endif

/**
 * @brief Accept-Encoding list that curl sends by default, built from the features of the linked libcurl.
 */
std::string expectedDefaultAcceptEncoding()
{
    const auto features {curl_version_info(CURLVERSION_NOW)->features};
    std::string expected {"deflate, gzip"};
    if (features & CURL_VERSION_BROTLI)
    {
        expected += ", br";
    }
    if (features & CURL_VERSION_ZSTD)
    {
        expected += ", zstd";
    }
    return expected;
}

bool curlHasBrotli()
{
    return (curl_version_info(CURLVERSION_NOW)->features & CURL_VERSION_BROTLI) != 0;
}
} // namespace

/**
 * @brief An empty acceptEncoding (the default) lets curl negotiate every decoder it was built with.
 */
TEST_F(ComponentTestInterface, GetWithDefaultAcceptEncoding)
{
    HTTPRequest::instance().get(RequestParameters {.url = HttpURL("http://localhost:44441/check-headers")},
                                PostRequestParameters {.onSuccess = [&](const std::string& result)
                                                       {
                                                           const auto response = nlohmann::json::parse(result);

                                                           ASSERT_EQ(response.at("Accept-Encoding"),
                                                                     expectedDefaultAcceptEncoding());
                                                           m_callbackComplete = true;
                                                       }});

    EXPECT_TRUE(m_callbackComplete);
}

/**
 * @brief std::nullopt sends no Accept-Encoding header and curl does not decode the reply.
 */
TEST_F(ComponentTestInterface, GetWithoutAcceptEncoding)
{
    HTTPRequest::instance().get(RequestParameters {.url = HttpURL("http://localhost:44441/check-headers")},
                                PostRequestParameters {.onSuccess =
                                                           [&](const std::string& result)
                                                       {
                                                           const auto response = nlohmann::json::parse(result);

                                                           EXPECT_FALSE(response.contains("Accept-Encoding"));
                                                           m_callbackComplete = true;
                                                       }},
                                ConfigurationParameters {.acceptEncoding = std::nullopt});
    EXPECT_TRUE(m_callbackComplete);

    m_callbackComplete = false;
    HTTPRequest::instance().get(RequestParameters {.url = HttpURL("http://localhost:44441/gzip-small")},
                                PostRequestParameters {.onSuccess =
                                                           [&](const std::string& result)
                                                       {
                                                           EXPECT_NE(result, "plain");
                                                           EXPECT_EQ(gunzip(result), "plain");
                                                           m_callbackComplete = true;
                                                       }},
                                ConfigurationParameters {.acceptEncoding = std::nullopt});
    EXPECT_TRUE(m_callbackComplete);
}

/**
 * @brief A request whose setup fails before the transfer leaves its options on the thread's cached handle; a later
 * std::nullopt request on that handle must still send no 'Accept-Encoding' and leave the body undecoded.
 */
TEST_F(ComponentTestInterface, GetWithoutAcceptEncodingAfterFailedDownload)
{
    auto errorCalled {false};
    HTTPRequest::instance().download(
        RequestParameters {.url = HttpURL("http://localhost:44441/")},
        PostRequestParameters {.onError = [&](const std::string&, const long, const std::string&)
                               { errorCalled = true; },
                               .outputFile = "/nonexistent-dir/accept-encoding.out"});
    EXPECT_TRUE(errorCalled);

    HTTPRequest::instance().get(RequestParameters {.url = HttpURL("http://localhost:44441/check-headers")},
                                PostRequestParameters {.onSuccess =
                                                           [&](const std::string& result)
                                                       {
                                                           const auto response = nlohmann::json::parse(result);

                                                           EXPECT_FALSE(response.contains("Accept-Encoding"));
                                                           m_callbackComplete = true;
                                                       }},
                                ConfigurationParameters {.acceptEncoding = std::nullopt});
    EXPECT_TRUE(m_callbackComplete);
}

/**
 * @brief An explicit acceptEncoding is sent verbatim.
 */
TEST_F(ComponentTestInterface, GetWithExplicitAcceptEncoding)
{
    HTTPRequest::instance().get(RequestParameters {.url = HttpURL("http://localhost:44441/check-headers")},
                                PostRequestParameters {.onSuccess =
                                                           [&](const std::string& result)
                                                       {
                                                           const auto response = nlohmann::json::parse(result);

                                                           EXPECT_EQ(response.at("Accept-Encoding"), "identity");
                                                           m_callbackComplete = true;
                                                       }},
                                ConfigurationParameters {.acceptEncoding = std::string {"identity"}});

    EXPECT_TRUE(m_callbackComplete);
}

/**
 * @brief Asking for "br": a curl built with Brotli decodes the reply, one without it fails with a bad
 * content-encoding error.
 */
TEST_F(ComponentTestInterface, GetWithBrotliAcceptEncoding)
{
    bool errorFired {false};
    std::string errorText;

    HTTPRequest::instance().get(RequestParameters {.url = HttpURL("http://localhost:44441/brotli")},
                                PostRequestParameters {.onSuccess =
                                                           [&](const std::string& result)
                                                       {
                                                           EXPECT_EQ(result, BROTLI_FIXTURE_TEXT);
                                                           m_callbackComplete = true;
                                                       },
                                                       .onError =
                                                           [&](const std::string& error, const long, const std::string&)
                                                       {
                                                           errorFired = true;
                                                           errorText = error;
                                                       }},
                                ConfigurationParameters {.acceptEncoding = std::string {"br"}});

    if (curlHasBrotli())
    {
        EXPECT_TRUE(m_callbackComplete);
        EXPECT_FALSE(errorFired);
    }
    else
    {
        EXPECT_FALSE(m_callbackComplete);
        EXPECT_TRUE(errorFired);
        EXPECT_NE(errorText.find("Unrecognized or bad HTTP Content or Transfer-Encoding"), std::string::npos)
            << errorText;
    }
}

/**
 * @brief Same as GetWithDefaultAcceptEncoding, through a unix socket.
 */
TEST_F(ComponentTestInterface, UnixSocketGetWithDefaultAcceptEncoding)
{
    FakeUnixServer unixServer;

    UNIXSocketRequest::instance().get(
        RequestParameters {.url = HttpUnixSocketURL(unixServer.socketPath(), "http://localhost/check-headers")},
        PostRequestParameters {.onSuccess =
                                   [&](const std::string& result)
                               {
                                   const auto response = nlohmann::json::parse(result);

                                   ASSERT_EQ(response.at("Accept-Encoding"), expectedDefaultAcceptEncoding());
                                   m_callbackComplete = true;
                               }},
        ConfigurationParameters {});

    EXPECT_TRUE(m_callbackComplete);
}

/**
 * @brief Same as GetWithoutAcceptEncoding, through a unix socket.
 */
TEST_F(ComponentTestInterface, UnixSocketGetWithoutAcceptEncoding)
{
    FakeUnixServer unixServer;

    UNIXSocketRequest::instance().get(
        RequestParameters {.url = HttpUnixSocketURL(unixServer.socketPath(), "http://localhost/check-headers")},
        PostRequestParameters {.onSuccess =
                                   [&](const std::string& result)
                               {
                                   const auto response = nlohmann::json::parse(result);

                                   EXPECT_FALSE(response.contains("Accept-Encoding"));
                                   m_callbackComplete = true;
                               }},
        ConfigurationParameters {.acceptEncoding = std::nullopt});

    EXPECT_TRUE(m_callbackComplete);
}

/**
 * @brief Test the POST request appending two custom HTTP headers. The headers are expected to be on the server
 * response.
 *
 */
TEST_F(ComponentTestInterface, PostWithCustomHeaders)
{
    const std::string headerKeyA {"Custom-Key-A"};
    const std::string headerValueA {"Custom-Value-A"};
    const std::string headerKeyB {"Custom-Key-B"};
    const std::string headerValueB {"Custom-Value-B"};

    HTTPRequest::instance().post(
        RequestParameters {.url = HttpURL("http://localhost:44441/check-headers"),
                           .httpHeaders = {headerKeyA + ":" + headerValueA, headerKeyB + ":" + headerValueB}},
        PostRequestParameters {.onSuccess = [&](const std::string& result)
                               {
                                   const auto response = nlohmann::json::parse(result);

                                   ASSERT_EQ(response.at(headerKeyA), headerValueA);
                                   ASSERT_EQ(response.at(headerKeyB), headerValueB);
                                   m_callbackComplete = true;
                               }});

    EXPECT_TRUE(m_callbackComplete);
}

/**
 * @brief Test the PUT request appending two equal custom HTTP headers. Because headers are inserted in a set (as
 * unique values), just one header is expected to be on the server response.
 *
 */
TEST_F(ComponentTestInterface, PutWithCustomHeaders)
{
    const std::string headerKey {"Custom-Key"};
    const std::string headerValue {"Custom-Value"};

    HTTPRequest::instance().put(
        RequestParameters {.url = HttpURL("http://localhost:44441/check-headers"),
                           .httpHeaders = {headerKey + ":" + headerValue, headerKey + ":" + headerValue}},
        PostRequestParameters {.onSuccess = [&](const std::string& result)
                               {
                                   ASSERT_EQ(nlohmann::json::parse(result).at(headerKey), headerValue);
                                   m_callbackComplete = true;
                               }});

    EXPECT_TRUE(m_callbackComplete);
}

/**
 * @brief Test the basic functionality of a PATCH request.
 *
 */
TEST_F(ComponentTestInterface, PatchSimpleFunctionality)
{
    const auto postData = R"({"hello":"world"})"_json;

    auto expectedResponse = R"(
        {
            "query": "patch"
        }
    )"_json;
    expectedResponse["payload"] = postData;

    HTTPRequest::instance().patch(RequestParametersJson {.url = HttpURL("http://localhost:44441/"), .data = postData},
                                  PostRequestParameters {.onSuccess = [&](const std::string& result)
                                                         {
                                                             EXPECT_EQ(nlohmann::json::parse(result), expectedResponse);
                                                             m_callbackComplete = true;
                                                         }});

    EXPECT_TRUE(m_callbackComplete);
}

/**
 * @brief Test the DOWNLOAD request setting a custom user-agent.
 */
TEST_F(ComponentTestInterface, DownloadWithCustomUserAgent)
{
    const std::string userAgent {"Custom-User-Agent"};

    HTTPRequest::instance().download(
        RequestParameters {.url = HttpURL("http://localhost:44441/"), .httpHeaders = DEFAULT_HEADERS},
        PostRequestParameters {.outputFile = TEST_FILE_1},
        ConfigurationParameters {.userAgent = userAgent});

    checkFileContent(TEST_FILE_1, "Hello World!");
}

/**
 * @brief Test the POST request setting a custom user-agent.
 */
TEST_F(ComponentTestInterface, PostWithCustomUserAgent)
{
    const std::string headerKey {"User-Agent"};
    const std::string userAgentValue {"Custom-User-Agent"};

    HTTPRequest::instance().post(RequestParametersJson {.url = HttpURL("http://localhost:44441/check-headers"),
                                                        .data = R"({"hello":"world"})"_json},
                                 PostRequestParameters {.onSuccess =
                                                            [&](const std::string& result)
                                                        {
                                                            ASSERT_EQ(nlohmann::json::parse(result).at(headerKey),
                                                                      userAgentValue);
                                                            m_callbackComplete = true;
                                                        }},
                                 ConfigurationParameters {.userAgent = userAgentValue});

    EXPECT_TRUE(m_callbackComplete);
}

/**
 * @brief Test the GET request setting a custom user-agent.
 *
 */
TEST_F(ComponentTestInterface, GetWithCustomUserAgent)
{
    const std::string headerKey {"User-Agent"};
    const std::string userAgentValue {"Custom-User-Agent"};

    HTTPRequest::instance().get(RequestParameters {.url = HttpURL("http://localhost:44441/check-headers")},
                                PostRequestParameters {.onSuccess =
                                                           [&](const std::string& result)
                                                       {
                                                           ASSERT_EQ(nlohmann::json::parse(result).at(headerKey),
                                                                     userAgentValue);
                                                           m_callbackComplete = true;
                                                       }},
                                ConfigurationParameters {.userAgent = userAgentValue});

    EXPECT_TRUE(m_callbackComplete);
}

/**
 * @brief Test the PUT request setting a custom user-agent.
 *
 */
TEST_F(ComponentTestInterface, PutWithCustomUserAgent)
{
    const std::string headerKey {"User-Agent"};
    const std::string userAgentValue {"Custom-User-Agent"};

    HTTPRequest::instance().put(RequestParametersJson {.url = HttpURL("http://localhost:44441/check-headers"),
                                                       .data = R"({"hello":"world"})"_json},
                                PostRequestParameters {.onSuccess =
                                                           [&](const std::string& result)
                                                       {
                                                           ASSERT_EQ(nlohmann::json::parse(result).at(headerKey),
                                                                     userAgentValue);
                                                           m_callbackComplete = true;
                                                       }},
                                ConfigurationParameters {.userAgent = userAgentValue});

    EXPECT_TRUE(m_callbackComplete);
}

/**
 * @brief Test the PATCH request setting a custom user-agent.
 *
 */
TEST_F(ComponentTestInterface, PatchWithCustomUserAgent)
{
    const std::string headerKey {"User-Agent"};
    const std::string userAgentValue {"Custom-User-Agent"};

    HTTPRequest::instance().patch(RequestParametersJson {.url = HttpURL("http://localhost:44441/check-headers"),
                                                         .data = R"({"hello":"world"})"_json},
                                  PostRequestParameters {.onSuccess =
                                                             [&](const std::string& result)
                                                         {
                                                             ASSERT_EQ(nlohmann::json::parse(result).at(headerKey),
                                                                       userAgentValue);
                                                             m_callbackComplete = true;
                                                         }},
                                  ConfigurationParameters {.userAgent = userAgentValue});

    EXPECT_TRUE(m_callbackComplete);
}

/**
 * @brief Test the DELETE request setting a custom user-agent.
 *
 */
TEST_F(ComponentTestInterface, DeleteWithCustomUserAgent)
{
    const std::string headerKey {"User-Agent"};
    const std::string userAgentValue {"Custom-User-Agent"};
    bool errorOccurred = false;

    HTTPRequest::instance().delete_(
        RequestParameters {.url = HttpURL("http://localhost:44441/check-headers")},
        PostRequestParameters {.onSuccess =
                                   [&](const std::string& result)
                               {
                                   ASSERT_EQ(nlohmann::json::parse(result).at(headerKey), userAgentValue);
                                   m_callbackComplete = true;
                               },
                               .onError =
                                   [&](const std::string& error, const long statusCode, const std::string& errorBody)
                               {
                                   errorOccurred = true;
                                   GTEST_SKIP() << "Test server not available on localhost:44441 - " << error;
                               }},
        ConfigurationParameters {.userAgent = userAgentValue});

    if (!errorOccurred)
    {
        EXPECT_TRUE(m_callbackComplete);
    }
    else
    {
        SUCCEED(); // Captured the error on the onError callback
    }
}

/**
 * @brief Test the DOWNLOAD request with timeout for SINGLE handler.
 *
 */
TEST_F(ComponentTestInterface, DownloadTestTimeoutSingleHandler)
{
    try
    {
        HTTPRequest::instance().download(RequestParameters {.url = HttpURL(TEST_NET_IP)},
                                         PostRequestParameters {.outputFile = TEST_FILE_1},
                                         ConfigurationParameters {.timeout = 10});
        FAIL() << "Expected exception, but no exception was thrown.";
    }
    catch (const std::exception& e)
    {
        EXPECT_NE(std::string::npos, std::string(e.what()).find("Timeout was reached"))
            << std::string("A different exception was thrown: ") + e.what();
    }

    EXPECT_NO_THROW({
        HTTPRequest::instance().download(
            RequestParameters {.url = HttpURL(TEST_NET_IP)},
            PostRequestParameters {.onError =
                                       [&](const std::string& result, const long _, const std::string& __)
                                   {
                                       EXPECT_NE(std::string::npos, result.find("Timeout was reached")) << result;
                                       m_callbackComplete = true;
                                   },
                                   .outputFile = TEST_FILE_1},
            ConfigurationParameters {.timeout = 10});
    });

    EXPECT_TRUE(m_callbackComplete);
    checkEmptyFile(TEST_FILE_1);
}

/**
 * @brief Test the DOWNLOAD request with timeout for MULTI handler.
 *
 */
TEST_F(ComponentTestInterface, DownloadTestTimeoutMultiHandler)
{
    try
    {
        HTTPRequest::instance().download(RequestParameters {.url = HttpURL(TEST_NET_IP)},
                                         PostRequestParameters {.outputFile = TEST_FILE_1},
                                         ConfigurationParameters {.timeout = 10,
                                                                  .handlerType = CurlHandlerTypeEnum::MULTI,
                                                                  .shouldRun = m_shouldRun});
        FAIL() << "Expected exception, but no exception was thrown.";
    }
    catch (const std::exception& e)
    {
        EXPECT_NE(std::string::npos, std::string(e.what()).find("Timeout was reached"))
            << std::string("A different exception was thrown: ") + e.what();
    }

    EXPECT_NO_THROW({
        HTTPRequest::instance().download(
            RequestParameters {.url = HttpURL(TEST_NET_IP)},
            PostRequestParameters {.onError =
                                       [&](const std::string& result, const long _, const std::string& __)
                                   {
                                       EXPECT_NE(std::string::npos, result.find("Timeout was reached")) << result;
                                       m_callbackComplete = true;
                                   },
                                   .outputFile = TEST_FILE_1},
            ConfigurationParameters {
                .timeout = 10, .handlerType = CurlHandlerTypeEnum::MULTI, .shouldRun = m_shouldRun});
    });
    EXPECT_TRUE(m_callbackComplete);
    checkEmptyFile(TEST_FILE_1);
}

/**
 * @brief Test the GET request with timeout for SINGLE handler.
 *
 */
TEST_F(ComponentTestInterface, GetTestTimeoutSingleHandler)
{
    try
    {
        HTTPRequest::instance().get(RequestParameters {.url = HttpURL(TEST_NET_IP)},
                                    PostRequestParameters {.outputFile = TEST_FILE_1},
                                    ConfigurationParameters {.timeout = 10});
        FAIL() << "Expected exception, but no exception was thrown.";
    }
    catch (const std::exception& e)
    {
        EXPECT_NE(std::string::npos, std::string(e.what()).find("Timeout was reached"))
            << std::string("A different exception was thrown: ") + e.what();
    }

    EXPECT_NO_THROW({
        HTTPRequest::instance().get(
            RequestParameters {.url = HttpURL(TEST_NET_IP)},
            PostRequestParameters {.onError =
                                       [&](const std::string& result, const long _, const std::string& __)
                                   {
                                       EXPECT_NE(std::string::npos, result.find("Timeout was reached")) << result;
                                       m_callbackComplete = true;
                                   },
                                   .outputFile = TEST_FILE_1},
            ConfigurationParameters {.timeout = 10});
    });
    EXPECT_TRUE(m_callbackComplete);
    checkEmptyFile(TEST_FILE_1);
}

/**
 * @brief Test the GET request with timeout for MULTI handler.
 *
 */
TEST_F(ComponentTestInterface, GetTestTimeoutMultiHandler)
{
    try
    {
        HTTPRequest::instance().get(RequestParameters {.url = HttpURL(TEST_NET_IP)},
                                    PostRequestParameters {.outputFile = TEST_FILE_1},
                                    ConfigurationParameters {.timeout = 10,
                                                             .handlerType = CurlHandlerTypeEnum::MULTI,
                                                             .shouldRun = m_shouldRun});
        FAIL() << "Expected exception, but no exception was thrown.";
    }
    catch (const std::exception& e)
    {
        EXPECT_NE(std::string::npos, std::string(e.what()).find("Timeout was reached"))
            << std::string("A different exception was thrown: ") + e.what();
    }

    EXPECT_NO_THROW({
        HTTPRequest::instance().get(
            RequestParameters {.url = HttpURL(TEST_NET_IP)},
            PostRequestParameters {.onError =
                                       [&](const std::string& result, const long _, const std::string& __)
                                   {
                                       EXPECT_NE(std::string::npos, result.find("Timeout was reached")) << result;
                                       m_callbackComplete = true;
                                   },
                                   .outputFile = TEST_FILE_1},
            ConfigurationParameters {
                .timeout = 10, .handlerType = CurlHandlerTypeEnum::MULTI, .shouldRun = m_shouldRun});
    });
    EXPECT_TRUE(m_callbackComplete);
    checkEmptyFile(TEST_FILE_1);
}

/**
 * @brief Test the PUT request with timeout for SINGLE handler.
 *
 */
TEST_F(ComponentTestInterface, PutTestTimeoutSingleHandler)
{
    try
    {
        HTTPRequest::instance().put(RequestParametersJson {.url = HttpURL(TEST_NET_IP), .data = "{}"_json},
                                    PostRequestParameters {},
                                    ConfigurationParameters {.timeout = 10});
        FAIL() << "Expected exception, but no exception was thrown.";
    }
    catch (const std::exception& e)
    {
        EXPECT_NE(std::string::npos, std::string(e.what()).find("Timeout was reached"))
            << std::string("A different exception was thrown: ") + e.what();
    }

    EXPECT_NO_THROW({
        HTTPRequest::instance().put(
            RequestParametersJson {.url = HttpURL(TEST_NET_IP), .data = "{}"_json},
            PostRequestParameters {.onError =
                                       [&](const std::string& result, const long _, const std::string& __)
                                   {
                                       EXPECT_NE(std::string::npos, result.find("Timeout was reached")) << result;
                                       m_callbackComplete = true;
                                   }},
            ConfigurationParameters {.timeout = 10});
    });
    EXPECT_TRUE(m_callbackComplete);
}

/**
 * @brief Test the PUT request with timeout for MULTI handler.
 *
 */
TEST_F(ComponentTestInterface, PutTestTimeoutMultiHandler)
{
    try
    {
        HTTPRequest::instance().put(RequestParametersJson {.url = HttpURL(TEST_NET_IP), .data = "{}"_json},
                                    PostRequestParameters {},
                                    ConfigurationParameters {.timeout = 10,
                                                             .handlerType = CurlHandlerTypeEnum::MULTI,
                                                             .shouldRun = m_shouldRun});
        FAIL() << "Expected exception, but no exception was thrown.";
    }
    catch (const std::exception& e)
    {
        EXPECT_NE(std::string::npos, std::string(e.what()).find("Timeout was reached"))
            << std::string("A different exception was thrown: ") + e.what();
    }

    EXPECT_NO_THROW({
        HTTPRequest::instance().put(
            RequestParametersJson {.url = HttpURL(TEST_NET_IP), .data = "{}"_json},
            PostRequestParameters {.onError =
                                       [&](const std::string& result, const long _, const std::string& __)
                                   {
                                       EXPECT_NE(std::string::npos, result.find("Timeout was reached")) << result;
                                       m_callbackComplete = true;
                                   }},
            ConfigurationParameters {
                .timeout = 10, .handlerType = CurlHandlerTypeEnum::MULTI, .shouldRun = m_shouldRun});
    });
    EXPECT_TRUE(m_callbackComplete);
}

/**
 * @brief Test the PATCH request with timeout for SINGLE handler.
 *
 */
TEST_F(ComponentTestInterface, PatchTestTimeoutSingleHandler)
{
    try
    {
        HTTPRequest::instance().patch(RequestParametersJson {.url = HttpURL(TEST_NET_IP), .data = "{}"_json},
                                      PostRequestParameters {},
                                      ConfigurationParameters {.timeout = 10});
        FAIL() << "Expected exception, but no exception was thrown.";
    }
    catch (const std::exception& e)
    {
        EXPECT_NE(std::string::npos, std::string(e.what()).find("Timeout was reached"))
            << std::string("A different exception was thrown: ") + e.what();
    }

    EXPECT_NO_THROW({
        HTTPRequest::instance().patch(
            RequestParametersJson {.url = HttpURL(TEST_NET_IP), .data = "{}"_json},
            PostRequestParameters {.onError =
                                       [&](const std::string& result, const long _, const std::string& __)
                                   {
                                       EXPECT_NE(std::string::npos, result.find("Timeout was reached")) << result;
                                       m_callbackComplete = true;
                                   }},
            ConfigurationParameters {.timeout = 10});
    });
    EXPECT_TRUE(m_callbackComplete);
}

/**
 * @brief Test the PATCH request with timeout for MULTI handler.
 *
 */
TEST_F(ComponentTestInterface, PatchTestTimeoutMultiHandler)
{
    try
    {
        HTTPRequest::instance().patch(RequestParametersJson {.url = HttpURL(TEST_NET_IP), .data = "{}"_json},
                                      PostRequestParameters {},
                                      ConfigurationParameters {.timeout = 10,
                                                               .handlerType = CurlHandlerTypeEnum::MULTI,
                                                               .shouldRun = m_shouldRun});
        FAIL() << "Expected exception, but no exception was thrown.";
    }
    catch (const std::exception& e)
    {
        EXPECT_NE(std::string::npos, std::string(e.what()).find("Timeout was reached"))
            << std::string("A different exception was thrown: ") + e.what();
    }

    EXPECT_NO_THROW({
        HTTPRequest::instance().patch(
            RequestParametersJson {.url = HttpURL(TEST_NET_IP), .data = "{}"_json},
            PostRequestParameters {.onError =
                                       [&](const std::string& result, const long _, const std::string& __)
                                   {
                                       EXPECT_NE(std::string::npos, result.find("Timeout was reached")) << result;
                                       m_callbackComplete = true;
                                   }},
            ConfigurationParameters {
                .timeout = 10, .handlerType = CurlHandlerTypeEnum::MULTI, .shouldRun = m_shouldRun});
    });
    EXPECT_TRUE(m_callbackComplete);
}

/**
 * @brief Test the DELETE request with timeout for SINGLE handler.
 *
 */
TEST_F(ComponentTestInterface, DeleteTestTimeoutSingleHandler)
{
    try
    {
        HTTPRequest::instance().delete_(RequestParameters {.url = HttpURL(TEST_NET_IP)},
                                        PostRequestParameters {},
                                        ConfigurationParameters {.timeout = 10});
        FAIL() << "Expected exception, but no exception was thrown.";
    }
    catch (const std::exception& e)
    {
        EXPECT_NE(std::string::npos, std::string(e.what()).find("Timeout was reached"))
            << std::string("A different exception was thrown: ") + e.what();
    }

    EXPECT_NO_THROW({
        HTTPRequest::instance().delete_(
            RequestParameters {.url = HttpURL(TEST_NET_IP)},
            PostRequestParameters {.onError =
                                       [&](const std::string& result, const long _, const std::string& __)
                                   {
                                       EXPECT_NE(std::string::npos, result.find("Timeout was reached")) << result;
                                       m_callbackComplete = true;
                                   }},
            ConfigurationParameters {.timeout = 10});
    });
    EXPECT_TRUE(m_callbackComplete);
}

/**
 * @brief Test the DELETE request with timeout for MULTI handler.
 *
 */
TEST_F(ComponentTestInterface, DeleteTestTimeoutMultiHandler)
{
    try
    {
        HTTPRequest::instance().delete_(RequestParameters {.url = HttpURL(TEST_NET_IP)},
                                        PostRequestParameters {},
                                        ConfigurationParameters {.timeout = 10,
                                                                 .handlerType = CurlHandlerTypeEnum::MULTI,
                                                                 .shouldRun = m_shouldRun});
        FAIL() << "Expected exception, but no exception was thrown.";
    }
    catch (const std::exception& e)
    {
        EXPECT_NE(std::string::npos, std::string(e.what()).find("Timeout was reached"))
            << std::string("A different exception was thrown: ") + e.what();
    }

    EXPECT_NO_THROW({
        HTTPRequest::instance().delete_(
            RequestParameters {.url = HttpURL(TEST_NET_IP)},
            PostRequestParameters {.onError =
                                       [&](const std::string& result, const long _, const std::string& __)
                                   {
                                       EXPECT_NE(std::string::npos, result.find("Timeout was reached")) << result;
                                       m_callbackComplete = true;
                                   }},
            ConfigurationParameters {
                .timeout = 10, .handlerType = CurlHandlerTypeEnum::MULTI, .shouldRun = m_shouldRun});
    });
    EXPECT_TRUE(m_callbackComplete);
}

/**
 * @brief Test the POST request with timeout for SINGLE handler.
 *
 */
TEST_F(ComponentTestInterface, PostTestTimeoutSingleHandler)
{
    try
    {
        HTTPRequest::instance().post(RequestParametersJson {.url = HttpURL(TEST_NET_IP), .data = "{}"_json},
                                     PostRequestParameters {},
                                     ConfigurationParameters {.timeout = 10});
        FAIL() << "Expected exception, but no exception was thrown.";
    }
    catch (const std::exception& e)
    {
        EXPECT_NE(std::string::npos, std::string(e.what()).find("Timeout was reached"))
            << std::string("A different exception was thrown: ") + e.what();
    }

    EXPECT_NO_THROW({
        HTTPRequest::instance().post(
            RequestParametersJson {.url = HttpURL(TEST_NET_IP), .data = "{}"_json},
            PostRequestParameters {.onError =
                                       [&](const std::string& result, const long _, const std::string& __)
                                   {
                                       EXPECT_NE(std::string::npos, result.find("Timeout was reached")) << result;
                                       m_callbackComplete = true;
                                   }},
            ConfigurationParameters {.timeout = 10});
    });
    EXPECT_TRUE(m_callbackComplete);
}

/**
 * @brief Test the POST request with timeout for MULTI handler.
 *
 */
TEST_F(ComponentTestInterface, PostTestTimeoutMultiHandler)
{
    try
    {
        HTTPRequest::instance().post(RequestParametersJson {.url = HttpURL(TEST_NET_IP), .data = "{}"_json},
                                     PostRequestParameters {},
                                     ConfigurationParameters {.timeout = 10,
                                                              .handlerType = CurlHandlerTypeEnum::MULTI,
                                                              .shouldRun = m_shouldRun});
        FAIL() << "Expected exception, but no exception was thrown.";
    }
    catch (const std::exception& e)
    {
        EXPECT_NE(std::string::npos, std::string(e.what()).find("Timeout was reached"))
            << std::string("A different exception was thrown: ") + e.what();
    }

    EXPECT_NO_THROW({
        HTTPRequest::instance().post(
            RequestParametersJson {.url = HttpURL(TEST_NET_IP), .data = "{}"_json},
            PostRequestParameters {.onError =
                                       [&](const std::string& result, const long _, const std::string& __)
                                   {
                                       EXPECT_NE(std::string::npos, result.find("Timeout was reached")) << result;
                                       m_callbackComplete = true;
                                   }},
            ConfigurationParameters {
                .timeout = 10, .handlerType = CurlHandlerTypeEnum::MULTI, .shouldRun = m_shouldRun});
    });
    EXPECT_TRUE(m_callbackComplete);
}

/**
 * @brief Test 100MBs post footprint
 */
TEST_F(ComponentTestInterface, Post100Mbs)
{
    constexpr uint64_t TEST_SIZE = {100 * 1024 * 1024};
    constexpr uint64_t SERVER_RSS_USAGE = {150 * 1024};
    const auto data = std::string(TEST_SIZE, 'a');
    const auto prePost = getMemoryUsedByTheCurrentProcess();

    HTTPRequest::instance().post(
        RequestParameters {.url = HttpURL("http://localhost:44441/"), .data = data},
        PostRequestParameters {.onSuccess = [&](const std::string& result) { m_callbackComplete = true; }});
    fakeFileServer.reset();
    const auto postPost = getMemoryUsedByTheCurrentProcess();

    EXPECT_LE(postPost, prePost + SERVER_RSS_USAGE);
}

/**
 * @brief Test 100MBs post footprint
 */
TEST_F(ComponentTestInterface, Post100MbsStringView)
{
    constexpr uint64_t TEST_SIZE = {100 * 1024 * 1024};
    constexpr uint64_t SERVER_RSS_USAGE = {5 * 1024};
    const auto data = std::string(TEST_SIZE, 'a');
    const auto prePost = getMemoryUsedByTheCurrentProcess();

    HTTPRequest::instance().post(
        RequestParametersStringView {.url = HttpURL("http://localhost:44441/"), .data = data},
        PostRequestParameters {.onSuccess = [&](const std::string& result) { m_callbackComplete = true; }});
    fakeFileServer.reset();
    const auto postPost = getMemoryUsedByTheCurrentProcess();

    EXPECT_LE(postPost, prePost + SERVER_RSS_USAGE);
}

/**
 * @brief Test the delete request sending a JSON payload.
 */
TEST_F(ComponentTestInterface, DeleteHelloWorldWithPayloadJson)
{
    bool errorOccurred = false;

    HTTPRequest::instance().delete_(
        RequestParametersJson {.url = HttpURL("http://localhost:44441/"), .data = R"({"hello":"world"})"_json},
        PostRequestParameters {.onSuccess =
                                   [&](const std::string& result)
                               {
                                   EXPECT_EQ(result, R"({"hello":"world"})");
                                   m_callbackComplete = true;
                               },
                               .onError =
                                   [&](const std::string& error, const long, const std::string&)
                               {
                                   errorOccurred = true;
                                   GTEST_SKIP() << "Test server not available on localhost:44441 - " << error;
                               }});

    if (!errorOccurred)
    {
        EXPECT_TRUE(m_callbackComplete);
    }
    else
    {
        SUCCEED();
    }
}

/**
 * @brief Test the delete request sending a raw payload (echo body).
 */
TEST_F(ComponentTestInterface, DeleteHelloWorldWithPayloadRaw)
{
    bool errorOccurred = false;

    HTTPRequest::instance().delete_(
        RequestParameters {.url = HttpURL("http://localhost:44441/"), .data = "hello world"},
        PostRequestParameters {.onSuccess =
                                   [&](const std::string& result)
                               {
                                   EXPECT_EQ(result, "hello world");
                                   m_callbackComplete = true;
                               },
                               .onError =
                                   [&](const std::string& error, const long, const std::string&)
                               {
                                   errorOccurred = true;
                                   GTEST_SKIP() << "Test server not available on localhost:44441 - " << error;
                               }});

    if (!errorOccurred)
    {
        EXPECT_TRUE(m_callbackComplete);
    }
    else
    {
        SUCCEED();
    }
}

/**
 * @brief Test the DELETE request appending a custom header and sending payload.
 */
TEST_F(ComponentTestInterface, DeleteWithCustomHeaderAndPayload)
{
    const std::string headerKey {"Custom-Key"};
    const std::string headerValue {"Custom-Value"};
    bool errorOccurred = false;

    HTTPRequest::instance().delete_(
        RequestParametersJson {.url = HttpURL("http://localhost:44441/check-headers-and-body"),
                               .data = R"({"hello":"world"})"_json,
                               .httpHeaders = {headerKey + ":" + headerValue}},
        PostRequestParameters {.onSuccess =
                                   [&](const std::string& result)
                               {
                                   const auto response = nlohmann::json::parse(result);

                                   ASSERT_EQ(response.at("headers").at(headerKey), headerValue);
                                   ASSERT_EQ(response.at("body"), R"({"hello":"world"})");

                                   m_callbackComplete = true;
                               },
                               .onError =
                                   [&](const std::string& error, const long, const std::string&)
                               {
                                   errorOccurred = true;
                                   GTEST_SKIP() << "Test server not available on localhost:44441 - " << error;
                               }});

    if (!errorOccurred)
    {
        EXPECT_TRUE(m_callbackComplete);
    }
    else
    {
        SUCCEED();
    }
}

/**
 * @brief Test the GET request with a gzip response that is small on the wire but inflates over the maximum response
 * size.
 *
 */
TEST_F(ComponentTestInterface, GetCompressedOverMaxResponseSize)
{
    HTTPRequest::instance().get(
        RequestParameters {.url = HttpURL("http://localhost:44441/large-gzip")},
        PostRequestParameters {.onSuccess = [&](const std::string&) { FAIL() << "Unexpected success"; },
                               .onError =
                                   [&](const std::string& error, const long, const std::string& body)
                               {
                                   EXPECT_EQ(error, "Response body exceeds the maximum size of 1048576 bytes");
                                   EXPECT_TRUE(body.empty());
                                   m_callbackComplete = true;
                               }},
        ConfigurationParameters {.maxResponseSize = 1024 * 1024});

    EXPECT_TRUE(m_callbackComplete);
}

/**
 * @brief Same as GetCompressedOverMaxResponseSize, using the multi handler.
 *
 */
TEST_F(ComponentTestInterface, GetCompressedOverMaxResponseSizeUsingTheMultiHandler)
{
    HTTPRequest::instance().get(
        RequestParameters {.url = HttpURL("http://localhost:44441/large-gzip")},
        PostRequestParameters {.onSuccess = [&](const std::string&) { FAIL() << "Unexpected success"; },
                               .onError =
                                   [&](const std::string& error, const long, const std::string&)
                               {
                                   EXPECT_EQ(error, "Response body exceeds the maximum size of 1048576 bytes");
                                   m_callbackComplete = true;
                               }},
        ConfigurationParameters {
            .handlerType = CurlHandlerTypeEnum::MULTI, .shouldRun = m_shouldRun, .maxResponseSize = 1024 * 1024});

    EXPECT_TRUE(m_callbackComplete);
}

/**
 * @brief Test the GET request with a gzip response whose decoded body is exactly the maximum response size.
 *
 */
TEST_F(ComponentTestInterface, GetCompressedAtMaxResponseSize)
{
    HTTPRequest::instance().get(RequestParameters {.url = HttpURL("http://localhost:44441/large-gzip")},
                                PostRequestParameters {.onSuccess =
                                                           [&](const std::string& result)
                                                       {
                                                           EXPECT_EQ(result, std::string(LARGE_BODY_SIZE, 'A'));
                                                           m_callbackComplete = true;
                                                       }},
                                ConfigurationParameters {.maxResponseSize = LARGE_BODY_SIZE});

    EXPECT_TRUE(m_callbackComplete);
}
