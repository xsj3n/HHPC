module HHPC.Data where
import HHPC.Error.ParsingError
import qualified Data.ByteString as BS
import Data.Binary (Word16)
import Data.Binary.Get
import Network.Socket (Family (AF_INET, AF_INET6))
import Data.Word
import Crypto.Random (getRandomBytes)
import qualified Data.ByteString.Lazy as BSL
import qualified Data.ByteString.Builder as BSL
import Data.Bits (xor)
import Data.Maybe (fromJust)
import Control.Monad (replicateM)

{-# INLINE stunHeaderByteSize #-}
stunHeaderByteSize :: Int
stunHeaderByteSize  = 20 

{-# INLINE transactionIdByteSize #-}
transactionIdByteSize :: Int
transactionIdByteSize  = 12

{-# INLINE transactionIdBitSize #-}
transactionIdBitSize :: Int
transactionIdBitSize  = 96

{-# INLINE attributeTypeLengthByteSize #-}
attributeTypeLengthByteSize :: Int
attributeTypeLengthByteSize = 32


{-# INLINE magicCookie #-}
magicCookie :: Word32 
magicCookie  = 0x2112A442

{-# INLINE magicCookie16 #-}
magicCookie16 :: Word16 
magicCookie16  = 0x2112


{-# INLINE bindRequestType #-}
bindRequestType :: Word16
bindRequestType  = 0x0001

{-# INLINE bindResponseType #-}
bindResponseType :: Word16
bindResponseType  = 0x0101

{-# INLINE bindRequestLength #-}
bindRequestLength :: Word16
bindRequestLength  = 0x0

{-# INLINE ipv4AddrFamily #-}
ipv4AddrFamily :: Word16
ipv4AddrFamily = 0x01

{-# INLINE ipv6AddrFamily #-}
ipv6AddrFamily :: Word16
ipv6AddrFamily = 0x02



generateTransactionId :: IO BS.ByteString
generateTransactionId = getRandomBytes transactionIdByteSize

concatCookieTransactionId :: BS.ByteString -> BS.ByteString
concatCookieTransactionId tid = tid <> (BS.toStrict . BSL.toLazyByteString $ BSL.word32BE magicCookie) 

-- concatAddrBytes :: Word64 -> Word64 -> BS.ByteString
-- concatAddrBytes x y = BS.toStrict . BSL.toLazyByteString $ BSL.word64BE x <> BSL.word64BE y  

xorBytes :: BS.ByteString -> BS.ByteString -> BS.ByteString
xorBytes x y = BS.pack $ BS.zipWith xor x y


newtype Username = Username BS.ByteString
  deriving (Show)
  
-- The following is the operation that the client will perform to hash
-- the username:
-- userhash = SHA-256(OpaqueString(username) ":" OpaqueString(realm))
newtype Userhash = Userhash BS.ByteString
  deriving (Show)
  
-- TODO: refer to https://datatracker.ietf.org/doc/html/rfc8489#section-14.5 onward regarding the
-- specifics of implementation. 
newtype MessageIntegrity       = MessageIntegrity       BS.ByteString -- 20 byte hmac-sha1 
  deriving (Show)
-- TODO: actually verify message integrity 

newtype MessageIntegritySHA256 = MessageIntegritySHA256 Word32
  deriving (Show)
  
newtype StunFingerprint        = StunFingerprint        Word32
  deriving (Show)

data ErrorCode = ErrorCode
  { errorClass   :: Word32 -- "The Class represents the hundreds digit of the error code... value must be between 1 & 3. 3 bit field. "
  , number       :: Word32 -- "The Number represents 10 and 1s ditgits, and its value MUST be between 0 and 99."
  , reasonPhrase :: BS.ByteString 
  }
  deriving (Show)


-- Presence of the REALM attribute in a request indicates that long-term
-- credentials are being used for authentication.  Presence in certain
-- error responses indicates that the server wishes the client to use a
-- long-term credential in that realm for authentication.
newtype Realm  = Realm BS.ByteString
  deriving (Show)
  
newtype Nounce = Nounce BS.ByteString
 deriving (Show)

data PasswordAlgorithm = PasswordAlgorithm 

-- only present if error-code attribute is 420 
newtype UnknownAttribute = UnknownAttribute Word16
  deriving (Show)
  
newtype Software = Software BS.ByteString
  deriving (Show)
  
type AlternateServer = MappedAddr

newtype AlternateDomain = AlternateDomain BS.ByteString

type Value                = BS.ByteString
type Type'                = Word16
type Length               = Word16
type TypeLength           = (Type', Length)
type TotalAttributeLength = Word16
type TypeLengthValue = Type' -> Length -> BS.ByteString



data MappedAddr = MappedAddr
  { mappedIPFamily  :: Family
  , mappedPort      :: Word16
  , mappedAddr4     :: Maybe Word32
  , mappedAddr6     :: Maybe BS.ByteString
  }
  deriving (Show)
  
newtype XORMappedAddr = XORMappedAddr MappedAddr 
  deriving (Show)
  
-- "In all cases, the XOR operation works on its inputs in network byte order (that is, the
-- order they will be encoded in the message)."
-- read in big endian, return data witin the data record as little endian (ACTUALLY WRONG haskell is is a higher level lang this shit doesnt matter, just put the bin ops in the bag)
type XORed = Bool

type TransactionId = BS.ByteString
getMappedAddr :: XORed -> Family -> TransactionId -> Get StunAttribute
getMappedAddr xored AF_INET _ = do 
  port <- getWord16be
  addr <- getWord32be
  let (p, a) = if xored then (port `xor` magicCookie16, addr `xor` magicCookie)
               else          (port, addr) 
  return $ SMappedAddr $ MappedAddr AF_INET p (Just a) Nothing
getMappedAddr xored AF_INET6 tid = do
  port <- getWord16be
  addr <- getByteString 128 
  let (p, a) = if xored then (port `xor` magicCookie16, concatCookieTransactionId tid `xorBytes` addr)
               else          (port , addr)
  return $ SMappedAddr $ MappedAddr AF_INET6 p Nothing $ Just a
getMappedAddr _ af _ = error $ "Illegal address family passed as an arguement: " ++ show af   

parseMappedAddr :: XORed -> TransactionId -> Value -> Either ParsingError StunAttribute
parseMappedAddr xored tid avalue =
  case runGetOrFail getWord16be (BSL.fromStrict avalue) of
    Left  (_, _, errStr) -> Left $ ParsingError $ "Failed family parsing -> " ++ errStr
    Right (uvalue, _, family) -> parseMappedAddr' uvalue family  
  where
    parseMappedAddr' :: BSL.ByteString -> Word16 -> Either ParsingError StunAttribute 
    parseMappedAddr' uvalue 0x01 = eitherParse $ runGetOrFail (getMappedAddr xored AF_INET  tid) uvalue 
    parseMappedAddr' uvalue 0x02 = eitherParse $ runGetOrFail (getMappedAddr xored AF_INET6 tid) uvalue
    parseMappedAddr' _      t = error $ "Unexpexted IP version code: " ++ show t 



parseErrorCode :: Length -> Value -> Either ParsingError StunAttribute
parseErrorCode len avalue = eitherParse . runGetOrFail getErrorCode $ BSL.fromStrict avalue 
  where
    getErrorCode :: Get StunAttribute
    getErrorCode = do
      code   <- getWord32be
      reason <- getByteString  $ fromIntegral len - 4 -- account for 32bit reserved, class, number field 
      let eclass = code `div` 100
          enum  = code `mod` 100
      return $ SErrorCode $ ErrorCode eclass enum reason 

parseUnkownAttributes :: Length -> Value -> Either ParsingError StunAttribute
parseUnkownAttributes len avalue = eitherParse $ runGetOrFail getUnknownAttributes $ BSL.fromStrict avalue   
  where
    getUnknownAttributes :: Get StunAttribute  
    getUnknownAttributes = do
      awords <- replicateM (fromIntegral len `div` 2) (getWord16be)
      let attrs = UnknownAttribute <$> awords 
      return $ SUnknownAttributes attrs 
  
    
-- for single field attributes 
parseAttr ::
  Bool   -> 
  String ->
  Length ->
  Value ->
  AttributeConstructor ->
  Either ParsingError StunAttribute
parseAttr b msg len avalue f =
  if b then Left $ ParsingError msg 
  else eitherParse . runGetOrFail getUsername $ BSL.fromStrict avalue 
  where
    getUsername :: Get StunAttribute 
    getUsername = f <$> (getByteString $ fromIntegral len) 
 
parseSha256 :: Value -> Either ParsingError StunAttribute
parseSha256 avalue = eitherParse
  $ runGetOrFail (SMessageIntegrity256 . MessageIntegritySHA256 <$> getWord32be)
    $ BSL.fromStrict avalue 

type AttributeConstructor = BS.ByteString -> StunAttribute      
data StunAttribute   
  =  SMappedAddr           MappedAddr
  | SUsername              Username
  | SUserhash              Userhash
  | SXORMappedAddrs        XORMappedAddr
  | SMessageIntegrity      MessageIntegrity
  | SMessageIntegrity256   MessageIntegritySHA256
  | SErrorCode             ErrorCode
  | SStunFingerprint       StunFingerprint
  | SRealm                 Realm
  | SNounce                Nounce
  | SPwdAlgorithms         [PasswordAlgorithm]
  | SUnknownAttributes     [UnknownAttribute]
  | SSoftware              Software
  | SAlternateServer       AlternateServer
  | SAlternateDomain       AlternateDomain

getStunAttribute ::  Type' -> Maybe BS.ByteString -> Length -> BS.ByteString -> Either ParsingError StunAttribute 
-- mandatory range:                    0x0000 -> 0x7FFF 
getStunAttribute 0x0001 tid     _   bytes = parseMappedAddr False (fromJust tid) bytes 
getStunAttribute 0x0006 Nothing len bytes = parseAttr
  (len > 763) "Username contained more than 763 octets" len bytes (SUsername . Username)
getStunAttribute 0x0008 Nothing len bytes = parseAttr
  (len /= 20) "Specified length of SHA-1 is not 20 octets" len bytes (SMessageIntegrity . MessageIntegrity)
getStunAttribute 0x0009 Nothing len bytes = parseErrorCode len bytes 
getStunAttribute 0x000A Nothing len bytes = parseUnkownAttributes len bytes 
getStunAttribute 0x0014 Nothing len bytes = parseAttr
  (len > 763) "Realm contained more than 763 octets" len bytes (SRealm . Realm)
getStunAttribute 0x0015 Nothing len bytes = parseAttr
  (len > 763) "Nounce contained more than 763 octets" len bytes (SNounce . Nounce)
getStunAttribute 0x001C Nothing _   bytes = parseSha256 bytes 
getStunAttribute 0x001D Nothing len bytes = undefined
getStunAttribute 0x001E Nothing len bytes = undefined
getStunAttribute 0x0020 tid     len bytes = parseMappedAddr True (fromJust tid) bytes 
-- optional range:                     0x8000 -> 0xFFFF
getStunAttribute 0x8002 Nothing len bytes = undefined
getStunAttribute 0x8003 Nothing len bytes = undefined
getStunAttribute 0x8022 Nothing len bytes = undefined
getStunAttribute 0x8023 Nothing len bytes = undefined
getStunAttribute 0x8028 Nothing len bytes = undefined
getStunAttribute _      _       _   _     = undefined 


-- TODO: consider stun usages - https://datatracker.ietf.org/doc/html/rfc8489?utm_source=chatgpt.com#section-13
