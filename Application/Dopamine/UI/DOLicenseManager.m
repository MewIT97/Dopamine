//
//  DOLicenseManager.m
//  Dopamine
//
//  MewIT SaaS License Integration (https://licenses.mewit.vn)
//  Works cleanly both inside TrollStore (unsandboxed) and sideloaded (sandboxed iOS 15-26).
//

#import "DOLicenseManager.h"
#import "DOLicenseSecrets.h"
#import <UIKit/UIKit.h>
@import Security;
#import <CommonCrypto/CommonDigest.h>
#import <sys/utsname.h>

extern CFPropertyListRef MGCopyAnswer(CFStringRef);

static NSString *const kDOLicenseKeychainService = @"vn.mewit.dopamine.license";
static NSString *const kDOLicenseKeychainAccountDeviceID = @"device_id";
static NSString *const kDOLicenseKeychainAccountRevoked = @"revoked_flag";
static NSString *const kDOLicenseKeychainAccountEnrolled = @"enrolled_flag";
static NSString *const kDOLicenseKeychainAccountRemoved = @"removed_flag";

static NSString *const kDOLicenseExternalPlistPath = @"/var/mobile/Library/Preferences/vn.mewit.dopamine.license.plist";
static NSString *const kDOLicenseDefaultsKeyRevoked = @"mewit_lic_revoked";
static NSString *const kDOLicenseDefaultsKeyRevokedReason = @"mewit_lic_revoked_reason";
static NSString *const kDOLicenseDefaultsKeyLicenseKey = @"mewit_lic_key";
static NSString *const kDOLicenseDefaultsKeyDeviceID = @"mewit_lic_device_id";
static NSString *const kDOLicenseDefaultsKeyEnrolled = @"mewit_lic_enrolled";
static NSString *const kDOLicenseDefaultsKeyRemoved = @"mewit_lic_removed_after_revoke";
static NSString *const kDOLicenseDefaultsKeyLastOK = @"mewit_lic_last_ok_ts";
static NSString *const kDOLicenseDefaultsKeyExpiry = @"mewit_lic_expiry_date";

@interface DOLicenseManager ()
@property (nonatomic, copy) NSString *cachedDeviceID;
@property (nonatomic, copy) NSString *cachedLicenseKey;
@end

@implementation DOLicenseManager

+ (instancetype)sharedManager
{
    static DOLicenseManager *shared = nil;
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        shared = [[DOLicenseManager alloc] init];
    });
    return shared;
}

#pragma mark - Keychain Helpers (Survive Reinstall in Sandbox)

- (nullable NSString *)keychainReadAccount:(NSString *)account
{
    NSDictionary *query = @{
        (__bridge id)kSecClass: (__bridge id)kSecClassGenericPassword,
        (__bridge id)kSecAttrService: kDOLicenseKeychainService,
        (__bridge id)kSecAttrAccount: account,
        (__bridge id)kSecReturnData: @YES,
        (__bridge id)kSecMatchLimit: (__bridge id)kSecMatchLimitOne,
    };
    CFTypeRef result = NULL;
    OSStatus status = SecItemCopyMatching((__bridge CFDictionaryRef)query, &result);
    if (status == errSecSuccess && result != NULL) {
        NSData *data = CFBridgingRelease(result);
        if ([data isKindOfClass:[NSData class]] && data.length > 0) {
            NSString *val = [[NSString alloc] initWithData:data encoding:NSUTF8StringEncoding];
            if (val.length > 0) return val;
        }
    }
    return nil;
}

- (void)keychainWriteString:(nullable NSString *)value forAccount:(NSString *)account
{
    NSDictionary *query = @{
        (__bridge id)kSecClass: (__bridge id)kSecClassGenericPassword,
        (__bridge id)kSecAttrService: kDOLicenseKeychainService,
        (__bridge id)kSecAttrAccount: account,
    };
    SecItemDelete((__bridge CFDictionaryRef)query);
    if (value.length == 0) return;

    NSData *data = [value dataUsingEncoding:NSUTF8StringEncoding];
    NSDictionary *addQuery = @{
        (__bridge id)kSecClass: (__bridge id)kSecClassGenericPassword,
        (__bridge id)kSecAttrService: kDOLicenseKeychainService,
        (__bridge id)kSecAttrAccount: account,
        (__bridge id)kSecValueData: data,
        (__bridge id)kSecAttrAccessible: (__bridge id)kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly,
    };
    SecItemAdd((__bridge CFDictionaryRef)addQuery, NULL);
}

#pragma mark - Device Identity

- (nullable NSString *)mgStringForKey:(NSString *)key
{
    CFPropertyListRef val = MGCopyAnswer((__bridge CFStringRef)key);
    if (!val) return nil;
    id obj = CFBridgingRelease(val);
    if ([obj isKindOfClass:[NSString class]]) {
        NSString *trimmed = [(NSString *)obj stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]];
        if (trimmed.length > 0) return trimmed;
    }
    return nil;
}

- (NSDictionary *)readExternalState
{
    NSDictionary *dict = [NSDictionary dictionaryWithContentsOfFile:kDOLicenseExternalPlistPath];
    return [dict isKindOfClass:[NSDictionary class]] ? dict : @{};
}

- (NSString *)deviceIdentifier
{
    if (self.cachedDeviceID.length > 0) {
        return self.cachedDeviceID;
    }

    // 1. Keychain first: guaranteed stable across sandboxed/unsandboxed states and app reinstalls
    NSString *deviceID = [self keychainReadAccount:kDOLicenseKeychainAccountDeviceID];

    // 2. Fallback to external plist (when TrollStore / jailbroken)
    if (deviceID.length == 0) {
        NSDictionary *ext = [self readExternalState];
        id extId = ext[@"device_id"];
        if ([extId isKindOfClass:[NSString class]] && [(NSString *)extId length] > 0) {
            deviceID = (NSString *)extId;
        }
    }

    // 3. Fallback to NSUserDefaults
    if (deviceID.length == 0) {
        deviceID = [[NSUserDefaults standardUserDefaults] stringForKey:kDOLicenseDefaultsKeyDeviceID];
    }

    // 4. First launch ever: prefer hardware UDID / Serial if readable (TrollStore), else IDFV / UUID
    if (deviceID.length == 0) {
        deviceID = [self mgStringForKey:@"UniqueDeviceID"];
    }
    if (deviceID.length == 0) {
        deviceID = [self mgStringForKey:@"SerialNumber"];
    }
    if (deviceID.length == 0) {
        deviceID = [UIDevice currentDevice].identifierForVendor.UUIDString ?: [NSUUID UUID].UUIDString;
    }

    // Persist immediately so identity NEVER shifts between sandboxed and jailbroken launches
    [self keychainWriteString:deviceID forAccount:kDOLicenseKeychainAccountDeviceID];
    NSUserDefaults *defaults = [NSUserDefaults standardUserDefaults];
    [defaults setObject:deviceID forKey:kDOLicenseDefaultsKeyDeviceID];
    [defaults synchronize];

    self.cachedDeviceID = deviceID;
    return self.cachedDeviceID;
}

- (NSString *)sha256Hex:(NSString *)input
{
    NSData *data = [input dataUsingEncoding:NSUTF8StringEncoding];
    unsigned char digest[CC_SHA256_DIGEST_LENGTH];
    CC_SHA256(data.bytes, (CC_LONG)data.length, digest);
    NSMutableString *hex = [NSMutableString stringWithCapacity:CC_SHA256_DIGEST_LENGTH * 2];
    for (int i = 0; i < CC_SHA256_DIGEST_LENGTH; i++) {
        [hex appendFormat:@"%02X", digest[i]];
    }
    return hex;
}

- (NSString *)deterministicLicenseKey
{
    if (self.cachedLicenseKey.length > 0) {
        return self.cachedLicenseKey;
    }
    NSString *seed = [NSString stringWithFormat:@"mewit.dopamine.v1:%@", [self deviceIdentifier]];
    NSString *hash = [self sha256Hex:seed];
    NSString *p1 = [hash substringWithRange:NSMakeRange(0, 4)];
    NSString *p2 = [hash substringWithRange:NSMakeRange(4, 4)];
    NSString *p3 = [hash substringWithRange:NSMakeRange(8, 4)];
    self.cachedLicenseKey = [NSString stringWithFormat:@"DOPA-%@-%@-%@", p1, p2, p3];
    return self.cachedLicenseKey;
}

- (NSString *)shortDisplayCode
{
    NSString *key = [self deterministicLicenseKey]; // DOPA-XXXX-XXXX-XXXX
    if (key.length >= 14) {
        return [key substringWithRange:NSMakeRange(5, 9)]; // XXXX-XXXX
    }
    return key;
}

- (NSString *)buildFlavor
{
    NSString *bundlePath = [NSBundle mainBundle].bundlePath;
    BOOL isRoothide = [[NSFileManager defaultManager] fileExistsAtPath:[bundlePath stringByAppendingPathComponent:@"Dopamine.roothide"]];
    BOOL hasMewRemote = [[NSFileManager defaultManager] fileExistsAtPath:[bundlePath stringByAppendingPathComponent:@"mewremote_rootless.deb"]] ||
                        [[NSFileManager defaultManager] fileExistsAtPath:[bundlePath stringByAppendingPathComponent:@"mewremote_roothide.deb"]];
    if (isRoothide) {
        return hasMewRemote ? @"roothide-mewremote" : @"roothide";
    }
    return hasMewRemote ? @"rootless-mewremote" : @"rootless";
}

- (NSString *)deviceLabel
{
    struct utsname u;
    memset(&u, 0, sizeof(u));
    uname(&u);
    NSString *model = u.machine[0] ? [NSString stringWithUTF8String:u.machine] : @"iPhone";
    NSString *iosVer = [UIDevice currentDevice].systemVersion ?: @"15";
    NSString *flavor = [self buildFlavor];
    NSString *shortCode = [self shortDisplayCode];

    NSString *userDevName = [self mgStringForKey:@"UserAssignedDeviceName"];
    if (userDevName.length == 0) {
        userDevName = [UIDevice currentDevice].name;
    }
    BOOL hasRealName = (userDevName.length > 0 &&
                        ![userDevName isEqualToString:@"iPhone"] &&
                        ![userDevName isEqualToString:@"iPad"] &&
                        ![userDevName isEqualToString:@"iPod touch"]);

    NSMutableArray<NSString *> *parts = [NSMutableArray array];
    [parts addObject:shortCode];
    if (hasRealName) {
        [parts addObject:userDevName];
    }
    [parts addObject:model];
    [parts addObject:[NSString stringWithFormat:@"iOS %@", iosVer]];
    [parts addObject:flavor];

    NSString *serial = [self mgStringForKey:@"SerialNumber"];
    if (serial.length > 0) {
        [parts addObject:serial];
    }

    NSString *label = [parts componentsJoinedByString:@" | "];
    if (label.length > 140) {
        label = [label substringToIndex:140];
    }
    return label;
}

- (nullable NSString *)deobfuscatedEnrollToken
{
    if (kDOLicenseTokenLen == 0) return nil;
    uint8_t *buf = (uint8_t *)malloc(kDOLicenseTokenLen + 1);
    if (!buf) return nil;
    for (size_t i = 0; i < kDOLicenseTokenLen; i++) {
        buf[i] = kDOLicenseTokenEnc[i] ^ kDOLicenseTokenMask[i % 32];
    }
    buf[kDOLicenseTokenLen] = 0;
    NSString *token = [[NSString alloc] initWithBytes:buf length:kDOLicenseTokenLen encoding:NSUTF8StringEncoding];
    memset(buf, 0, kDOLicenseTokenLen + 1);
    free(buf);
    return (token.length > 0) ? token : nil;
}

#pragma mark - Persistent Local State

- (void)saveStateRevoked:(BOOL)revoked
                  reason:(nullable NSString *)reason
                enrolled:(BOOL)enrolled
              expiryDate:(nullable NSString *)expiryDate
{
    NSString *key = [self deterministicLicenseKey];
    NSString *devID = [self deviceIdentifier];
    NSNumber *nowTs = @((long long)[[NSDate date] timeIntervalSince1970]);

    // Keychain (works in sandbox & survives reinstall)
    [self keychainWriteString:(revoked ? @"1" : nil) forAccount:kDOLicenseKeychainAccountRevoked];
    if (enrolled) {
        [self keychainWriteString:@"1" forAccount:kDOLicenseKeychainAccountEnrolled];
    }
    if (!revoked) {
        [self keychainWriteString:nil forAccount:kDOLicenseKeychainAccountRemoved];
    }

    // NSUserDefaults
    NSUserDefaults *defaults = [NSUserDefaults standardUserDefaults];
    [defaults setObject:key forKey:kDOLicenseDefaultsKeyLicenseKey];
    [defaults setObject:devID forKey:kDOLicenseDefaultsKeyDeviceID];
    [defaults setBool:revoked forKey:kDOLicenseDefaultsKeyRevoked];
    if (reason.length > 0) {
        [defaults setObject:reason forKey:kDOLicenseDefaultsKeyRevokedReason];
    } else if (!revoked) {
        [defaults removeObjectForKey:kDOLicenseDefaultsKeyRevokedReason];
    }
    if (enrolled) {
        [defaults setBool:YES forKey:kDOLicenseDefaultsKeyEnrolled];
    }
    if (!revoked) {
        [defaults setBool:NO forKey:kDOLicenseDefaultsKeyRemoved];
        [defaults setObject:nowTs forKey:kDOLicenseDefaultsKeyLastOK];
    }
    if (expiryDate.length > 0) {
        [defaults setObject:expiryDate forKey:kDOLicenseDefaultsKeyExpiry];
    }
    [defaults synchronize];

    // External plist (best-effort when unsandboxed / TrollStore / jailbroken)
    NSMutableDictionary *ext = [[self readExternalState] mutableCopy];
    ext[@"device_id"] = devID;
    ext[@"license_key"] = key;
    ext[@"revoked"] = @(revoked);
    if (reason.length > 0) {
        ext[@"revoked_reason"] = reason;
    } else if (!revoked) {
        [ext removeObjectForKey:@"revoked_reason"];
    }
    if (enrolled) {
        ext[@"enrolled"] = @YES;
    }
    if (!revoked) {
        ext[@"removed_after_revoke"] = @NO;
        ext[@"last_ok_ts"] = nowTs;
    }
    if (expiryDate.length > 0) {
        ext[@"expiry_date"] = expiryDate;
    }
    [ext writeToFile:kDOLicenseExternalPlistPath atomically:YES];
}

- (BOOL)isRevokedLocally
{
    if ([[self keychainReadAccount:kDOLicenseKeychainAccountRevoked] isEqualToString:@"1"]) {
        return YES;
    }
    NSString *myKey = [self deterministicLicenseKey];
    NSUserDefaults *defaults = [NSUserDefaults standardUserDefaults];
    if ([defaults boolForKey:kDOLicenseDefaultsKeyRevoked]) {
        NSString *savedKey = [defaults stringForKey:kDOLicenseDefaultsKeyLicenseKey];
        if (savedKey.length == 0 || [savedKey isEqualToString:myKey]) {
            return YES;
        }
    }
    NSDictionary *ext = [self readExternalState];
    if ([ext[@"revoked"] boolValue]) {
        NSString *savedKey = ext[@"license_key"];
        if (![savedKey isKindOfClass:[NSString class]] || savedKey.length == 0 || [savedKey isEqualToString:myKey]) {
            return YES;
        }
    }
    return NO;
}

- (BOOL)isEnrolledLocally
{
    if ([[self keychainReadAccount:kDOLicenseKeychainAccountEnrolled] isEqualToString:@"1"]) {
        return YES;
    }
    if ([[NSUserDefaults standardUserDefaults] boolForKey:kDOLicenseDefaultsKeyEnrolled]) {
        return YES;
    }
    NSDictionary *ext = [self readExternalState];
    return [ext[@"enrolled"] boolValue];
}

- (BOOL)isRemovedAfterRevoke
{
    if ([[self keychainReadAccount:kDOLicenseKeychainAccountRemoved] isEqualToString:@"1"]) {
        return YES;
    }
    if ([[NSUserDefaults standardUserDefaults] boolForKey:kDOLicenseDefaultsKeyRemoved]) {
        return YES;
    }
    NSDictionary *ext = [self readExternalState];
    return [ext[@"removed_after_revoke"] boolValue];
}

- (void)markRemovedAfterRevoke:(BOOL)removed
{
    [self keychainWriteString:(removed ? @"1" : nil) forAccount:kDOLicenseKeychainAccountRemoved];
    NSUserDefaults *defaults = [NSUserDefaults standardUserDefaults];
    [defaults setBool:removed forKey:kDOLicenseDefaultsKeyRemoved];
    [defaults synchronize];

    NSMutableDictionary *ext = [[self readExternalState] mutableCopy];
    ext[@"removed_after_revoke"] = @(removed);
    [ext writeToFile:kDOLicenseExternalPlistPath atomically:YES];
}

- (NSString *)localRevokedReason
{
    NSString *reason = [[NSUserDefaults standardUserDefaults] stringForKey:kDOLicenseDefaultsKeyRevokedReason];
    if (reason.length > 0) return reason;
    NSDictionary *ext = [self readExternalState];
    id extReason = ext[@"revoked_reason"];
    if ([extReason isKindOfClass:[NSString class]] && [(NSString *)extReason length] > 0) {
        return (NSString *)extReason;
    }
    return @"Giấy phép đã bị thu hồi.";
}

#pragma mark - HTTP Helper

- (NSURLSession *)ephemeralSessionWithTimeout:(NSTimeInterval)timeout
{
    NSURLSessionConfiguration *config = [NSURLSessionConfiguration ephemeralSessionConfiguration];
    config.timeoutIntervalForRequest = timeout;
    config.timeoutIntervalForResource = timeout + 1.0;
    config.requestCachePolicy = NSURLRequestReloadIgnoringLocalCacheData;
    config.URLCache = nil;
    return [NSURLSession sessionWithConfiguration:config];
}

- (void)postJSONToPath:(NSString *)path
                  body:(NSDictionary *)body
           bearerToken:(nullable NSString *)bearerToken
               timeout:(NSTimeInterval)timeout
            completion:(void (^)(NSInteger statusCode, NSDictionary * _Nullable json, NSError * _Nullable error))completion
{
    NSString *urlString = [NSString stringWithFormat:@"%@%@", DO_LICENSE_BASE_URL, path];
    NSURL *url = [NSURL URLWithString:urlString];
    if (!url) {
        if (completion) completion(0, nil, [NSError errorWithDomain:@"DOLicenseManager" code:-1 userInfo:nil]);
        return;
    }

    NSMutableURLRequest *req = [NSMutableURLRequest requestWithURL:url
                                                       cachePolicy:NSURLRequestReloadIgnoringLocalCacheData
                                                   timeoutInterval:timeout];
    req.HTTPMethod = @"POST";
    [req setValue:@"application/json; charset=utf-8" forHTTPHeaderField:@"Content-Type"];
    [req setValue:@"application/json" forHTTPHeaderField:@"Accept"];
    if (bearerToken.length > 0) {
        [req setValue:[NSString stringWithFormat:@"Bearer %@", bearerToken] forHTTPHeaderField:@"Authorization"];
    }
    req.HTTPBody = [NSJSONSerialization dataWithJSONObject:body options:0 error:nil];

    NSURLSession *session = [self ephemeralSessionWithTimeout:timeout];
    NSURLSessionDataTask *task = [session dataTaskWithRequest:req completionHandler:^(NSData *data, NSURLResponse *response, NSError *error) {
        [session finishTasksAndInvalidate];
        if (error) {
            if (completion) completion(0, nil, error);
            return;
        }
        NSInteger code = [(NSHTTPURLResponse *)response statusCode];
        NSDictionary *parsed = nil;
        if (data.length > 0) {
            id obj = [NSJSONSerialization JSONObjectWithData:data options:0 error:nil];
            if ([obj isKindOfClass:[NSDictionary class]]) {
                parsed = (NSDictionary *)obj;
            }
        }
        if (completion) completion(code, parsed, nil);
    }];
    [task resume];
}

- (BOOL)isRevocationErrorCode:(nullable NSString *)errCode
{
    if (![errCode isKindOfClass:[NSString class]] || errCode.length == 0) return NO;
    NSSet *revocationErrors = [NSSet setWithArray:@[
        @"license_revoked",
        @"license_inactive",
        @"license_expired",
        @"device_mismatch",
        @"vendor_suspended",
        @"vendor_subscription_expired"
    ]];
    return [revocationErrors containsObject:errCode];
}

- (NSString *)vietnameseReasonForErrorCode:(nullable NSString *)errCode json:(nullable NSDictionary *)json
{
    if ([errCode isEqualToString:@"license_expired"] || [json[@"is_expired"] boolValue]) {
        return @"Giấy phép đã hết hạn.";
    }
    if ([errCode isEqualToString:@"license_revoked"] || [json[@"is_revoked"] boolValue]) {
        return @"Giấy phép đã bị thu hồi.";
    }
    if ([errCode isEqualToString:@"license_inactive"]) {
        return @"Giấy phép đang bị tạm khóa.";
    }
    if ([errCode isEqualToString:@"device_mismatch"]) {
        return @"Giấy phép không khớp thiết bị.";
    }
    return @"Giấy phép không còn hiệu lực.";
}

#pragma mark - Public API

- (void)activateOnlyWithTimeout:(NSTimeInterval)timeout
                     completion:(nullable void (^)(DOLicenseCheckResult result, NSString * _Nullable reason))completion
{
    NSString *appVersion = [[NSBundle mainBundle] objectForInfoDictionaryKey:@"CFBundleShortVersionString"] ?: @"3.0";
    NSDictionary *body = @{
        @"license_key": [self deterministicLicenseKey],
        @"device_id": [self deviceIdentifier],
        @"product": DO_LICENSE_PRODUCT_CODE,
        @"device_label": [self deviceLabel],
        @"app_id": DO_LICENSE_PRODUCT_CODE,
        @"app_version": appVersion,
        @"build": [self buildFlavor],
    };

    [self postJSONToPath:@"/activate.php" body:body bearerToken:nil timeout:timeout completion:^(NSInteger statusCode, NSDictionary *json, NSError *error) {
        if (error || statusCode == 0 || statusCode >= 500 || statusCode == 429) {
            if ([self isRevokedLocally]) {
                if (completion) completion(DOLicenseCheckResultRevoked, [self localRevokedReason]);
            } else {
                if (completion) completion(DOLicenseCheckResultOfflineAllowed, nil);
            }
            return;
        }

        if (statusCode == 200 && [json[@"ok"] boolValue]) {
            NSString *expiry = [json[@"expiry_date"] isKindOfClass:[NSString class]] ? json[@"expiry_date"] : nil;
            [self saveStateRevoked:NO reason:nil enrolled:YES expiryDate:expiry];
            if (completion) completion(DOLicenseCheckResultValid, nil);
            return;
        }

        NSString *errCode = [json[@"error"] isKindOfClass:[NSString class]] ? json[@"error"] : nil;
        if (statusCode == 403 && [self isRevocationErrorCode:errCode]) {
            NSString *reason = [self vietnameseReasonForErrorCode:errCode json:json];
            [self saveStateRevoked:YES reason:reason enrolled:YES expiryDate:nil];
            if (completion) completion(DOLicenseCheckResultRevoked, reason);
            return;
        }

        if (statusCode == 404) {
            if (completion) completion(DOLicenseCheckResultNotEnrolled, nil);
            return;
        }

        if ([self isRevokedLocally]) {
            if (completion) completion(DOLicenseCheckResultRevoked, [self localRevokedReason]);
        } else {
            if (completion) completion(DOLicenseCheckResultOfflineAllowed, nil);
        }
    }];
}

- (void)verifyLicenseWithTimeout:(NSTimeInterval)timeout
                      completion:(void (^)(DOLicenseCheckResult result, NSString * _Nullable reason))completion
{
    NSDictionary *body = @{
        @"license_key": [self deterministicLicenseKey],
        @"product": DO_LICENSE_PRODUCT_CODE,
        @"device_id": [self deviceIdentifier],
    };

    [self postJSONToPath:@"/verify.php" body:body bearerToken:nil timeout:timeout completion:^(NSInteger statusCode, NSDictionary *json, NSError *error) {
        if (error || statusCode == 0 || statusCode >= 500 || statusCode == 429) {
            if ([self isRevokedLocally]) {
                if (completion) completion(DOLicenseCheckResultRevoked, [self localRevokedReason]);
            } else {
                if (completion) completion(DOLicenseCheckResultOfflineAllowed, nil);
            }
            return;
        }

        if (statusCode == 200 && json) {
            BOOL valid = [json[@"valid"] boolValue];
            NSString *expiry = [json[@"expiry_date"] isKindOfClass:[NSString class]] ? json[@"expiry_date"] : nil;
            if (valid) {
                [self saveStateRevoked:NO reason:nil enrolled:YES expiryDate:expiry];
                BOOL isActivated = [json[@"is_activated"] boolValue];
                if (!isActivated) {
                    [self activateOnlyWithTimeout:5.0 completion:nil];
                }
                if (completion) completion(DOLicenseCheckResultValid, nil);
                return;
            } else {
                NSString *reason = [self vietnameseReasonForErrorCode:nil json:json];
                [self saveStateRevoked:YES reason:reason enrolled:YES expiryDate:expiry];
                if (completion) completion(DOLicenseCheckResultRevoked, reason);
                return;
            }
        }

        if (statusCode == 403 && json) {
            NSString *errCode = [json[@"error"] isKindOfClass:[NSString class]] ? json[@"error"] : nil;
            if ([self isRevocationErrorCode:errCode]) {
                NSString *reason = [self vietnameseReasonForErrorCode:errCode json:json];
                [self saveStateRevoked:YES reason:reason enrolled:YES expiryDate:nil];
                if (completion) completion(DOLicenseCheckResultRevoked, reason);
                return;
            }
        }

        if (statusCode == 404) {
            if (completion) completion(DOLicenseCheckResultNotEnrolled, nil);
            return;
        }

        if ([self isRevokedLocally]) {
            if (completion) completion(DOLicenseCheckResultRevoked, [self localRevokedReason]);
        } else {
            if (completion) completion(DOLicenseCheckResultOfflineAllowed, nil);
        }
    }];
}

- (void)enrollAndActivateWithTimeout:(NSTimeInterval)timeout
                          completion:(void (^)(DOLicenseCheckResult result, NSString * _Nullable reason))completion
{
    NSString *token = [self deobfuscatedEnrollToken];
    if (token.length == 0) {
        [self activateOnlyWithTimeout:timeout completion:completion];
        return;
    }

    NSDictionary *createBody = @{
        @"action": @"create",
        @"product": DO_LICENSE_PRODUCT_CODE,
        @"license_key": [self deterministicLicenseKey],
        @"username": [self deviceLabel],
        @"status": @"active",
    };

    [self postJSONToPath:@"/api.php" body:createBody bearerToken:token timeout:timeout completion:^(NSInteger statusCode, NSDictionary *json, NSError *error) {
        if (error || statusCode == 0 || statusCode >= 500 || statusCode == 429) {
            if ([self isRevokedLocally]) {
                if (completion) completion(DOLicenseCheckResultRevoked, [self localRevokedReason]);
            } else {
                if (completion) completion(DOLicenseCheckResultOfflineAllowed, nil);
            }
            return;
        }

        // Whether newly created (200) or already exists (400), always proceed to activate.php
        [self activateOnlyWithTimeout:timeout completion:completion];
    }];
}

- (DOLicenseCheckResult)enrollAndActivateSyncWithTimeout:(NSTimeInterval)timeout
                                                  reason:(NSString * _Nullable * _Nullable)reasonOut
{
    __block DOLicenseCheckResult finalResult = [self isRevokedLocally] ? DOLicenseCheckResultRevoked : DOLicenseCheckResultOfflineAllowed;
    __block NSString *finalReason = [self isRevokedLocally] ? [self localRevokedReason] : nil;

    dispatch_semaphore_t sema = dispatch_semaphore_create(0);
    [self enrollAndActivateWithTimeout:timeout completion:^(DOLicenseCheckResult result, NSString * _Nullable reason) {
        finalResult = result;
        finalReason = reason;
        dispatch_semaphore_signal(sema);
    }];

    dispatch_time_t waitTime = dispatch_time(DISPATCH_TIME_NOW, (int64_t)((timeout + 1.5) * NSEC_PER_SEC));
    dispatch_semaphore_wait(sema, waitTime);

    if (reasonOut) {
        *reasonOut = finalReason;
    }
    return finalResult;
}

@end
