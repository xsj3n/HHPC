{-# LANGUAGE GADTs #-}
module HHPC.Net where
import HHPC.Data
import HHPC.Error.ParsingError
import HHPC.Error.GeneralError
import Network.Socket
import Control.Exception (try)
import Control.Exception.Base (IOException)
import Data.Maybe (listToMaybe)
import qualified Data.ByteString as BS 
import qualified Data.ByteString.Lazy as BSL 
import Data.Binary.Put
import Crypto.Random (getRandomBytes)
import Data.Binary (Word32)
import Data.Word (Word16)
import Data.Binary.Get (Get, getWord16be, getWord32be, getByteString, runGet, skip, getWord64be, runGetOrFail, runGetIncremental, pushChunk)
import Control.Exception (throwIO)
import Network.Socket.ByteString (sendAll, recv)
import Control.Monad (when)
import Data.Binary (Word8)
import Data.Binary (Word64)


--
-- connectivity 
-- 

hints :: AddrInfo
hints = defaultHints
 { addrFamily = AF_INET
 , addrSocketType = Datagram 
 }

stunServerNames :: [HostName]
stunServerNames =
  [ "stun1.l.google.com",
    "stun2.l.google.com",
    "stun3.l.google.com",
    "stun4.l.google.com"
  ]

-- TODO: exmaine error handling again 
resolve :: [HostName] -> IO [AddrInfo]
resolve [] = throwIO $ userError "Failed to resolve STUN server domain names." 
resolve (x:xs) = do
  result <- try (getAddrInfo (Just hints) (Just x) (Just "19302")) :: IO (Either IOException  [AddrInfo]) 
  case result of 
    Left  _ -> resolve xs
    Right r -> return r               
      
resolveStunAddrs :: IO AddrInfo
resolveStunAddrs = do
  addr <- resolve stunServerNames  
  case (listToMaybe addr) of
      Nothing -> throwIO impossibleError 
      Just a -> return a


-- TODO: implement parsers for attributes now types are setup 

stunRequest :: BS.ByteString -> BS.ByteString
stunRequest tid = BS.toStrict . runPut $ do
  putWord16be bindRequestType
  putWord16be bindRequestLength
  putWord32be magicCookie
  putByteString tid

stunHeaderParser :: Get (Word16, Word16, Word32, BS.ByteString)
stunHeaderParser = do
  mtype <- getWord16be
  len   <- getWord16be
  ckie  <- getWord32be
  tid   <- getByteString transactionIdByteSize
  return (mtype, len, ckie, tid)



stunAttributeTLParser :: Get TypeLength 
stunAttributeTLParser = do
  atype <- getWord16be
  alen  <- getWord16be
  return (atype, alen) 

stunAttributeVParser :: Type' -> Length -> Get StunAttribute
stunAttributeVParser atype len = undefined

recvAttributes :: Socket -> TotalAttributeLength -> IO [StunAttribute]
recvAttributes sock totalLen = parseTLVs 0 [] totalLen
  where
    parseTLVs :: Word16 -> [StunAttribute] -> TotalAttributeLength -> IO [StunAttribute]
    parseTLVs bytesAccum attrAccum endLen = do    
      tlresponse <- recv sock attributeTypeLengthByteSize
      let (atype, vlen) = runGet stunAttributeTLParser $ BSL.fromStrict tlresponse

      vresponse <- recv sock $ fromIntegral vlen 
      let attrValue   = runGet (stunAttributeVParser vlen) $ BSL.fromStrict vresponse
          currentRead = attributeTypeLengthByteSize + fromIntegral vlen
      
      if currentRead == fromIntegral endLen then return attrAccum 
      else parseTLVs (bytesAccum + attributeTypeLengthByteSize + vlen) (attrValue : attrAccum)  

mkStunRequest :: IO () -- should return address 
mkStunRequest = do
  addr <- resolveStunAddrs
  sock <- socket (addrFamily addr) (addrSocketType addr) (addrProtocol addr)
  tid <- generateTransactionId
  connect sock $ addrAddress addr
  sendAll sock $ stunRequest tid 

  hresponse <- recv sock stunHeaderByteSize
  let (mtype, totalLen, ckie, rtid) = runGet stunHeaderParser $ BSL.fromStrict hresponse
  when (ckie /= magicCookie || rtid /= tid) $ throwIO $ userError "Bad request, transaction id or cookie is incorrect"
  when (mtype /= bindResponseType) $ throwIO $ userError "Bad request, message type is invalid"

  attrs <- recvAttributes sock totalLen
  return ()  
  


   
